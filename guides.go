package main

import (
	"bytes"
	_ "embed"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

//go:embed GUIDES.md
var guidesMarkdown []byte

func (*App) GuidesHTML() (string, error) {
	var output bytes.Buffer
	md := goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	if err := md.Convert(guidesMarkdown, &output); err != nil {
		return "", err
	}
	return output.String(), nil
}
