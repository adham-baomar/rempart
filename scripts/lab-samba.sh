#!/usr/bin/env bash
# scripts/lab-samba.sh
#
# Preuve de détection sur un annuaire réel et jetable : provisionne un domaine
# Samba isolé, le collecte, y crée des défauts, le collecte à nouveau, puis
# vérifie que chaque règle visée est conforme avant et en défaut après, sur
# l'objet attendu.
#
# Le script ne se connecte qu'à 127.0.0.1, sur le domaine qu'il vient de créer,
# et supprime tout à la fin. Il exige root (ports 88, 389, 636) et les paquets
# samba-ad-dc, ldb-tools, jq et openssl.
#
# Usage : sudo scripts/lab-samba.sh [chemin du binaire rempart]
set -euo pipefail

REMPART=$(realpath "${1:-./rempart}")
[ -x "$REMPART" ] || { echo "binaire rempart introuvable : $REMPART" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "lancer ce script avec sudo" >&2; exit 2; }
for tool in samba samba-tool ldbmodify ldbsearch jq openssl; do
	command -v "$tool" >/dev/null || { echo "outil manquant : $tool" >&2; exit 2; }
done
# samba-tool exige le Python pour lequel les modules Samba ont été compilés.
PY=""
for p in /usr/bin/python3 /usr/bin/python3.[0-9] /usr/bin/python3.[0-9][0-9]; do
	if [ -x "$p" ] && "$p" -c 'import ldb, samba' 2>/dev/null; then PY=$p; break; fi
done
[ -n "$PY" ] || { echo "aucun Python ne charge les modules Samba" >&2; exit 2; }
for port in 88 389 636; do
	if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
		echo "le port $port est déjà utilisé : arrêter le service en place" >&2
		exit 2
	fi
done

WORK=$(mktemp -d /tmp/rempart-samba.XXXXXX)
SAMBA_PID=""
cleanup() {
	status=$?
	if [ -n "$SAMBA_PID" ]; then
		kill "$SAMBA_PID" 2>/dev/null || true
		wait "$SAMBA_PID" 2>/dev/null || true
	fi
	if [ "$status" != 0 ] && [ -f "$WORK/samba.log" ]; then
		echo "--- fin du journal Samba ---" >&2
		tail -20 "$WORK/samba.log" >&2
	fi
	rm -rf "$WORK"
	exit "$status"
}
trap cleanup EXIT

REALM=ISOLE.TEST
FQDN=dc01.isole.test
BASE=DC=isole,DC=test
PASSWORD="Aa1-$(openssl rand -hex 16)"
# Adresse annoncée pour le DC dans le DNS du domaine jetable. Elle n'est jamais
# jointe (la collecte vise 127.0.0.1) : une adresse de bouclage serait écartée
# par le contrôle des sous-réseaux.
DC_ADDRESS=10.1.2.3
TARGET="$WORK/ad"
SAM="$TARGET/private/sam.ldb"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$FQDN" \
	-addext "subjectAltName=DNS:$FQDN" \
	-keyout "$WORK/tls.key" -out "$WORK/tls.pem" 2>/dev/null
chmod 600 "$WORK/tls.key"

st() { "$PY" "$(command -v samba-tool)" "$@"; }
local_st() { st "$@" -H "$SAM"; }

echo "==> provisionnement du domaine jetable $REALM"
st domain provision --realm="$REALM" --domain=ISOLE --server-role=dc \
	--dns-backend=SAMBA_INTERNAL --adminpass="$PASSWORD" --host-name=dc01 \
	--host-ip="$DC_ADDRESS" --targetdir="$TARGET" \
	--option="interfaces=lo" --option="bind interfaces only=yes" \
	--option="tls certfile=$WORK/tls.pem" --option="tls keyfile=$WORK/tls.key" \
	--option="tls cafile=$WORK/tls.pem" >"$WORK/provision.log" 2>&1 ||
	{ tail -20 "$WORK/provision.log" >&2; exit 1; }

samba -s "$TARGET/etc/smb.conf" -F -M single >"$WORK/samba.log" 2>&1 &
SAMBA_PID=$!
for _ in $(seq 60); do
	if (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null; then break; fi
	sleep 1
done
sleep 2


sid_of() {
	ldbsearch -H "$SAM" "(sAMAccountName=$1)" objectSid | sed -n 's/^objectSid: //p'
}
# modify DN attribut valeur : remplace la valeur d'un attribut.
modify() {
	printf 'dn: %s\nchangetype: modify\nreplace: %s\n%s: %s\n' "$1" "$2" "$2" "$3" >"$WORK/change.ldif"
	ldbmodify -H "$SAM" "$WORK/change.ldif" >/dev/null
}
user_dn() { echo "CN=$1,CN=Users,$BASE"; }
new_user() { local_st user create "$1" "$PASSWORD" >/dev/null; }
# zone_updates 0|1 : règle les mises à jour dynamiques de la zone du domaine
# (propriété DNS 2 : 2 = sécurisées seulement, 1 = non sécurisées acceptées).
zone_updates() {
	"$PY" - "$SAM" "DC=isole.test,CN=MicrosoftDNS,DC=DomainDnsZones,$BASE" "$1" <<'PYTHON'
import struct, sys
import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

path, dn, value = sys.argv[1], sys.argv[2], int(sys.argv[3])
lp = LoadParm()
lp.load_default()
db = SamDB(url=path, session_info=system_session(), lp=lp)
entry = db.search(base=dn, scope=ldb.SCOPE_BASE, attrs=["dNSProperty"])[0]
values, found = [], False
for raw in entry.get("dNSProperty", []):
    blob = bytearray(bytes(raw))
    if struct.unpack_from("<I", blob, 16)[0] == 2:
        blob[20], found = value, True
    values.append(bytes(blob))
if not found:
    values.append(struct.pack("<IIIII", 1, 1, 0, 1, 2) + bytes([value, 0]))
message = ldb.Message(ldb.Dn(db, dn))
message["dNSProperty"] = ldb.MessageElement(values, ldb.FLAG_MOD_REPLACE, "dNSProperty")
db.modify(message)
PYTHON
}

collect() {
	printf '%s\n' "$PASSWORD" | "$REMPART" collect --domain isole.test \
		--server 127.0.0.1 --dns-server 127.0.0.1 --auth simple \
		-u "Administrator@isole.test" --password-stdin \
		--ca-file "$WORK/tls.pem" --tls-server-name "$FQDN" \
		-o "$WORK/$1.json" >"$WORK/$1.log" 2>&1 ||
		{ tail -20 "$WORK/$1.log" >&2; exit 1; }
	"$REMPART" analyze "$WORK/$1.json" -o "$WORK/$1-report.json" >/dev/null
}

echo "==> état de départ durci"
modify "$BASE" ms-DS-MachineAccountQuota 0
local_st domain passwordsettings set --min-pwd-length=14 --complexity=on \
	--store-plaintext=off --account-lockout-threshold=5 >/dev/null
local_st sites subnet create 10.0.0.0/8 Default-First-Site-Name >/dev/null
zone_updates 2
collect avant

echo "==> création des défauts"
local_st user enable Guest >/dev/null
local_st user create lab-desc "$PASSWORD" --description="mdp : Secret-Canari-42" >/dev/null

for name in lab-spn lab-asrep-t0 lab-asrep lab-des lab-vide lab-groupe lab-admincount lab-dns lab-acl lab-dcsync; do
	new_user "$name"
done
local_st group addmembers "Domain Admins" lab-spn,lab-asrep-t0 >/dev/null
local_st spn add HTTP/lab.isole.test lab-spn >/dev/null
modify "$(user_dn lab-spn)" userAccountControl 66048       # mot de passe sans expiration
modify "$(user_dn lab-asrep-t0)" userAccountControl 4194816 # sans pré-authentification
modify "$(user_dn lab-asrep)" userAccountControl 4194816
modify "$(user_dn lab-des)" userAccountControl 2097664     # DES seulement
modify "$(user_dn lab-vide)" userAccountControl 544        # PASSWD_NOTREQD
modify "$(user_dn lab-admincount)" adminCount 1
local_st group add lab-primaire >/dev/null
local_st group addmembers lab-primaire lab-groupe >/dev/null
modify "$(user_dn lab-groupe)" primaryGroupID "$(sid_of lab-primaire | sed 's/.*-//')"
local_st group addmembers DnsAdmins lab-dns >/dev/null

local_st dsacl set --objectdn="$(user_dn 'Domain Admins')" \
	--sddl="(A;;GA;;;$(sid_of lab-acl))" >/dev/null
dcsync=$(sid_of lab-dcsync)
local_st dsacl set --objectdn="$BASE" \
	--sddl="(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;$dcsync)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;$dcsync)" >/dev/null

local_st computer create LAB-DELEG >/dev/null
modify "CN=LAB-DELEG,CN=Computers,$BASE" userAccountControl 528384 # délégation non contrainte
local_st computer create LAB-ANCIEN >/dev/null
modify "CN=LAB-ANCIEN,CN=Computers,$BASE" userAccountControl 4096
modify "CN=LAB-ANCIEN,CN=Computers,$BASE" operatingSystem "Windows Server 2012 R2 Standard"
modify "CN=LAB-ANCIEN,CN=Computers,$BASE" operatingSystemVersion "6.3 (9600)"
modify "CN=DC01,OU=Domain Controllers,$BASE" operatingSystem "Windows Server 2012 R2 Standard"
modify "CN=DC01,OU=Domain Controllers,$BASE" operatingSystemVersion "6.3 (9600)"

# Confusions d'identité : SPN avec une espace de largeur nulle, délégation vers
# krbtgt, UPN d'un autre compte, nom du DC porté par un poste.
for name in lab-hspn lab-krbdeleg lab-upn; do
	new_user "$name"
done
modify "$(user_dn lab-hspn)" servicePrincipalName "$(printf 'HTTP/lab\xe2\x80\x8bfantome.isole.test')"
modify "$(user_dn lab-krbdeleg)" msDS-AllowedToDelegateTo "krbtgt/$REALM"
# Samba refuse un UPN déjà pris : le compte visé est donc créé après.
modify "$(user_dn lab-upn)" userPrincipalName lab-cible
new_user lab-cible
local_st computer create LAB-DOUBLE >/dev/null
modify "CN=LAB-DOUBLE,CN=Computers,$BASE" dNSHostName "$FQDN"

local_st group add lab-pso >/dev/null
local_st group addmembers lab-pso lab-des >/dev/null
local_st domain passwordsettings pso create lab-faible 10 --min-pwd-length=8 \
	--account-lockout-threshold=0 >/dev/null
local_st domain passwordsettings pso apply lab-faible lab-pso >/dev/null

modify "$BASE" ms-DS-MachineAccountQuota 10
local_st domain passwordsettings set --min-pwd-length=6 --complexity=off \
	--store-plaintext=on --account-lockout-threshold=0 >/dev/null
local_st sites subnet remove 10.0.0.0/8 >/dev/null
local_st sites subnet create 192.0.2.0/24 Default-First-Site-Name >/dev/null
zone_updates 1
collect apres

# fails rapport règle objet : la règle est en défaut et une de ses preuves
# nomme l'objet.
fails() {
	jq -e --arg rule "$2" --arg object "$3" \
		'any(.findings[]; .rule_id == $rule and .status == "fail"
		     and (del(.remediation, .description, .references, .title) | tostring | ascii_downcase | contains($object | ascii_downcase)))' \
		"$1" >/dev/null
}
status_of() {
	jq -r --arg rule "$2" '.findings[] | select(.rule_id == $rule) | .status' "$1"
}

EXPECTED="
RMP-PRIV-001 lab-spn
RMP-PRIV-005 lab-groupe
RMP-PRIV-006 DnsAdmins
RMP-PRIV-007 lab-admincount
RMP-PRIV-016 lab-vide
RMP-PRIV-017 Guest
RMP-PRIV-020 lab-desc
RMP-KRB-001 lab-spn
RMP-KRB-002 lab-asrep-t0
RMP-KRB-003 lab-asrep
RMP-KRB-004 LAB-DELEG
RMP-KRB-005 lab-des
RMP-KRB-014 lab-hspn
RMP-KRB-015 lab-krbdeleg
RMP-PRIV-022 lab-upn
RMP-PRIV-023 LAB-DOUBLE
RMP-ACL-003 lab-acl
RMP-ACL-004 lab-dcsync
RMP-PROTO-001 isole.test
RMP-PROTO-002 isole.test
RMP-PROTO-003 isole.test
RMP-PROTO-004 isole.test
RMP-PROTO-007 lab-faible
RMP-PROTO-009 lab-faible
RMP-PROTO-041 DC01
RMP-PROTO-042 LAB-ANCIEN
RMP-PROTO-043 DC01
RMP-PROTO-045 isole.test
"

echo "==> vérification"
ok=0
ko=0
while read -r rule object; do
	[ -n "$rule" ] || continue
	before=$(status_of "$WORK/avant-report.json" "$rule")
	after=$(status_of "$WORK/apres-report.json" "$rule")
	if [ "$before" = pass ] && fails "$WORK/apres-report.json" "$rule" "$object"; then
		printf '  OK     %-14s %s\n' "$rule" "$object"
		ok=$((ok + 1))
	else
		printf '  ÉCHEC  %-14s %s (avant : %s, après : %s)\n' "$rule" "$object" "$before" "$after"
		ko=$((ko + 1))
	fi
done <<<"$EXPECTED"

if grep -q 'Secret-Canari-42' "$WORK/apres-report.json"; then
	echo "  ÉCHEC  le mot de passe de la description est recopié dans le rapport"
	ko=$((ko + 1))
fi

echo "==> $ok détection(s) prouvée(s), $ko échec(s)"
[ "$ko" = 0 ]
