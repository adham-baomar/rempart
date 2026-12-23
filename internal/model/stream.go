// internal/model/stream.go
//
// Lecture et écriture JSON en flux des gros fichiers (snapshot, forêt).
// encoding/json encode une valeur entière en mémoire avant de l'écrire, et la
// lit entière avant de la décoder : sur un annuaire de 500 000 objets, cela
// ajoute plusieurs gigaoctets. Ici les tableaux sont traités élément par
// élément. Le format produit est identique, octet pour octet, à celui de
// json.Encoder.
package model

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

var (
	marshalerType     = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	snapshotPtrType   = reflect.TypeFor[*Snapshot]()
)

type jsonField struct {
	name      string
	index     int
	omitempty bool
}

// streamFields renvoie les champs JSON de la structure t s'il est sûr de la
// parcourir champ par champ : ni encodage propre, ni champ embarqué, ni option
// d'étiquette autre qu'omitempty. Sinon la valeur est confiée à encoding/json.
func streamFields(t reflect.Type) ([]jsonField, bool) {
	if t.Kind() != reflect.Struct {
		return nil, false
	}
	p := reflect.PointerTo(t)
	if p.Implements(marshalerType) || p.Implements(textMarshalerType) {
		return nil, false
	}
	var fields []jsonField
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous {
			return nil, false
		}
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" && opts == "" {
			continue
		}
		if opts != "" && opts != "omitempty" {
			return nil, false
		}
		if name == "" {
			name = f.Name
		}
		fields = append(fields, jsonField{name: name, index: i, omitempty: opts == "omitempty"})
	}
	return fields, len(fields) > 0
}

func isStreamedSlice(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 &&
		!t.Implements(marshalerType) && !t.Implements(textMarshalerType)
}

// isEmptyJSON reproduit la règle d'omitempty.
func isEmptyJSON(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Struct:
		return false
	default:
		return v.IsZero()
	}
}

type streamWriter struct {
	w      io.Writer
	indent bool
	err    error
}

func (sw *streamWriter) raw(s string) {
	if sw.err == nil {
		_, sw.err = io.WriteString(sw.w, s)
	}
}

func (sw *streamWriter) newline(depth int) {
	if sw.indent {
		sw.raw("\n" + strings.Repeat("  ", depth))
	}
}

func (sw *streamWriter) marshal(v reflect.Value, depth int) {
	if sw.err != nil {
		return
	}
	var b []byte
	var err error
	if sw.indent {
		b, err = json.MarshalIndent(v.Interface(), strings.Repeat("  ", depth), "  ")
	} else {
		b, err = json.Marshal(v.Interface())
	}
	if err != nil {
		sw.err = err
		return
	}
	_, sw.err = sw.w.Write(b)
}

func (sw *streamWriter) value(v reflect.Value, depth int) {
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		if _, ok := streamFields(v.Type().Elem()); ok {
			v = v.Elem()
		}
	}
	if fields, ok := streamFields(v.Type()); ok {
		sw.raw("{")
		n := 0
		for _, f := range fields {
			fv := v.Field(f.index)
			if f.omitempty && isEmptyJSON(fv) {
				continue
			}
			if n > 0 {
				sw.raw(",")
			}
			n++
			sw.newline(depth + 1)
			sw.raw(`"` + f.name + `":`)
			if sw.indent {
				sw.raw(" ")
			}
			sw.value(fv, depth+1)
		}
		if n > 0 {
			sw.newline(depth)
		}
		sw.raw("}")
		return
	}
	if isStreamedSlice(v.Type()) && !v.IsNil() && v.Len() > 0 {
		sw.raw("[")
		for i := range v.Len() {
			if i > 0 {
				sw.raw(",")
			}
			sw.newline(depth + 1)
			// Seuls les snapshots d'une forêt sont à leur tour parcourus.
			if e := v.Index(i); e.Type() == snapshotPtrType {
				sw.value(e, depth+1)
			} else {
				sw.marshal(e, depth+1)
			}
		}
		sw.newline(depth)
		sw.raw("]")
		return
	}
	sw.marshal(v, depth)
}

// writeStream écrit v (pointeur sur une structure) puis un saut de ligne, comme
// json.Encoder.
func writeStream(w io.Writer, v any, indent bool) error {
	sw := &streamWriter{w: w, indent: indent}
	sw.value(reflect.ValueOf(v), 0)
	sw.raw("\n")
	return sw.err
}

// expectDelim consomme le délimiteur want.
func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return unexpectedEOF(err)
	}
	if tok != want {
		return fmt.Errorf("« %c » attendu, « %v » lu", want, tok)
	}
	return nil
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readObject parcourt l'objet dont « { » vient d'être lu et appelle field pour
// chaque clé ; field consomme la valeur. « } » est consommée.
func readObject(dec *json.Decoder, field func(key string) error) error {
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return unexpectedEOF(err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("nom de champ attendu, « %v » lu", tok)
		}
		if err := field(key); err != nil {
			return unexpectedEOF(err)
		}
	}
	return expectDelim(dec, '}')
}

// lookupField cherche key comme encoding/json : nom exact, sinon sans casse.
func lookupField(fields []jsonField, key string) (jsonField, bool) {
	for _, f := range fields {
		if f.name == key {
			return f, true
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.name, key) {
			return f, true
		}
	}
	return jsonField{}, false
}

// readValue décode la valeur suivante dans v (adressable).
func readValue(dec *json.Decoder, v reflect.Value) error {
	t := v.Type()
	structType := t
	if t.Kind() == reflect.Pointer {
		structType = t.Elem()
	}
	fields, isStruct := streamFields(structType)
	if !isStruct && !isStreamedSlice(t) {
		return dec.Decode(v.Addr().Interface())
	}
	tok, err := dec.Token()
	if err != nil {
		return unexpectedEOF(err)
	}
	if tok == nil { // null
		if t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			v.SetZero()
		}
		return nil
	}
	if isStruct {
		if tok != json.Delim('{') {
			return fmt.Errorf("objet %s attendu, « %v » lu", structType.Name(), tok)
		}
		if t.Kind() == reflect.Pointer {
			if v.IsNil() {
				v.Set(reflect.New(structType))
			}
			v = v.Elem()
		}
		return readObject(dec, func(key string) error {
			f, ok := lookupField(fields, key)
			if !ok {
				var skip json.RawMessage
				return dec.Decode(&skip)
			}
			return readValue(dec, v.Field(f.index))
		})
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("tableau attendu, « %v » lu", tok)
	}
	out := reflect.MakeSlice(t, 0, 0)
	zero := reflect.Zero(t.Elem())
	for dec.More() {
		out = reflect.Append(out, zero)
		e := out.Index(out.Len() - 1)
		if t.Elem() == snapshotPtrType {
			err = readValue(dec, e)
		} else {
			err = dec.Decode(e.Addr().Interface())
		}
		if err != nil {
			return unexpectedEOF(err)
		}
	}
	v.Set(out)
	return expectDelim(dec, ']')
}
