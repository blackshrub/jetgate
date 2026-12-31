// Answers with all texts that the standard library of Go has found in the body.
package main

import (
	"encoding/json"
	"encoding/xml"
	"log"
	"net/http"
)

type element struct {
	XMLName    xml.Name
	Attributes []xml.Attr `xml:",any,attr"`
	Text       string     `xml:",chardata"`
	Inner      []element  `xml:",any"`
}

func (e element) texts() []string {
	found := []string{e.XMLName.Local, e.Text}
	for _, a := range e.Attributes {
		found = append(found, a.Name.Local, a.Value)
	}
	for _, inner := range e.Inner {
		found = append(found, inner.texts()...)
	}
	return found
}

func texts(value any) []string {
	found := []string{}
	switch value := value.(type) {
	case string:
		found = append(found, value)
	case []any:
		for _, inner := range value {
			found = append(found, texts(inner)...)
		}
	case map[string]any:
		for key, inner := range value {
			found = append(append(found, key), texts(inner)...)
		}
	}
	return found
}

func answer(path string, read func(r *http.Request) ([]string, error)) {
	http.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		found, err := read(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(found)
	})
}

func main() {
	answer("/multipart", func(r *http.Request) ([]string, error) {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			return nil, err
		}
		found := []string{}
		for name, values := range r.MultipartForm.Value {
			found = append(append(found, name), values...)
		}
		for name, files := range r.MultipartForm.File {
			for _, file := range files {
				found = append(found, name, file.Filename)
			}
		}
		return found, nil
	})
	answer("/json", func(r *http.Request) ([]string, error) {
		var value any
		err := json.NewDecoder(r.Body).Decode(&value)
		return texts(value), err
	})
	answer("/xml", func(r *http.Request) ([]string, error) {
		var root element
		err := xml.NewDecoder(r.Body).Decode(&root)
		return root.texts(), err
	})
	log.Fatal(http.ListenAndServe(":8000", nil))
}
