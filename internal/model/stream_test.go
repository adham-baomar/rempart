// internal/model/stream_test.go
//
// Le JSON écrit et lu en flux doit être identique à celui d'encoding/json.
package model

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fill remplit récursivement tous les champs exportés, pour que chaque champ du
// format soit comparé, y compris ceux ajoutés plus tard.
func fill(v reflect.Value, depth int) {
	if depth > 12 {
		return
	}
	switch {
	case v.Type() == reflect.TypeFor[time.Time]():
		v.Set(reflect.ValueOf(time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)))
		return
	case v.Type() == reflect.TypeFor[json.RawMessage]():
		v.SetBytes([]byte(`{"a":1}`))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), depth+1)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 2, 2)
		for i := range 2 {
			fill(s.Index(i), depth+1)
		}
		v.Set(s)
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), depth+1)
		}
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k, depth+1)
		fill(e, depth+1)
		m.SetMapIndex(k, e)
		v.Set(m)
	case reflect.String:
		v.SetString("a<b>&é\u2028")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	}
}

func standardJSON(t *testing.T, v any, indent bool) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestStreamMatchesEncodingJSON(t *testing.T) {
	var full Snapshot
	fill(reflect.ValueOf(&full).Elem(), 0)
	full.SchemaVersion = SchemaVersion
	empty := Snapshot{SchemaVersion: SchemaVersion, Users: []User{}, Trusts: []Trust{}, Containers: &Containers{}}
	bundle := ForestBundle{SchemaVersion: SchemaVersion, Kind: KindForest, Domains: []*Snapshot{&full, &empty}}

	for _, indent := range []bool{false, true} {
		for name, v := range map[string]any{"complet": &full, "vide": &empty, "forêt": &bundle} {
			var got bytes.Buffer
			if err := writeStream(&got, v, indent); err != nil {
				t.Fatal(err)
			}
			want := standardJSON(t, v, indent)
			if !bytes.Equal(got.Bytes(), want) {
				i := 0
				for i < min(got.Len(), len(want)) && got.Bytes()[i] == want[i] {
					i++
				}
				t.Fatalf("%s (indent=%v) : écart à l'octet %d\nflux     %.120q\nstandard %.120q",
					name, indent, i, got.Bytes()[i:], want[i:])
			}

			// Lecture : même résultat que json.Unmarshal.
			std, str := reflect.New(reflect.TypeOf(v).Elem()), reflect.New(reflect.TypeOf(v).Elem())
			stdErr := json.Unmarshal(want, std.Interface())
			strErr := readValue(json.NewDecoder(bytes.NewReader(want)), str.Elem())
			if (stdErr == nil) != (strErr == nil) {
				t.Fatalf("%s : erreurs différentes : %v / %v", name, stdErr, strErr)
			}
			if stdErr == nil && !reflect.DeepEqual(std.Interface(), str.Interface()) {
				t.Fatalf("%s : lecture différente", name)
			}
		}
	}
}

func TestReadInputRejectsBrokenFiles(t *testing.T) {
	for _, in := range []string{
		``, `null`, `[]`, `{`, `{"schema_version":1`, `{"schema_version":1,"users":[{}`,
		`{"schema_version":1,"users":{}}`, `{"schema_version":1} x`, `{"schema_version":1}{}`,
	} {
		if _, err := ReadInput(strings.NewReader(in)); err == nil {
			t.Errorf("%q accepté", in)
		}
	}
}

// FuzzReadInput vérifie qu'aucun fichier ne fait paniquer le lecteur.
func FuzzReadInput(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"users":[{"dn":"a"}],"trusts":null}`))
	f.Add([]byte(`{"schema_version":1,"kind":"forest","meta":{},"forest":{},"domains":[{"schema_version":1}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ReadInput(bytes.NewReader(data))
		_, _ = ReadSnapshot(bytes.NewReader(data))
	})
}
