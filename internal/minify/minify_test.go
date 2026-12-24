package minify

import "testing"

func TestCSS(t *testing.T) {
	for in, want := range map[string]string{
		"/* x */ a > b , c :hover { color : red ; margin: 0 -1px; }\n\n":              "a>b,c :hover{color :red;margin:0 -1px}",
		"a{width:calc( 100% - (2px + 1em) ) !important}":                              "a{width:calc(100% - (2px + 1em))!important}",
		`a::before{content:"  /* no */ "; background:url(data:image/svg+xml, <a b>)}`: `a::before{content:"  /* no */ ";background:url(data:image/svg+xml, <a b>)}`,
		"@media (min-width: 5px) and (max-width : 9px) { a { --x: ; } }":              "@media (min-width:5px) and (max-width :9px){a{--x: }}",
		"/*! MIT */ a{b:c}": "/*! MIT */a{b:c}",
	} {
		if got := CSS(in); got != want {
			t.Errorf("CSS(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestJS(t *testing.T) {
	for in, want := range map[string]string{
		"let a = 1 // c\nlet b = a / 2; /* d */ let c = /[/]\\/ x/g.test('// no')": "let a=1\nlet b=a/2;let c=/[/]\\/ x/g.test('// no')",
		"const s = `a  ${ b ? `x ${ {y: 1}.y } ` : \"}\" }  // c`;":                "const s=`a  ${b?`x ${{y:1}.y} `:\"}\"}  // c`;",
		"a = b\n(c)\n+ +d":  "a=b\n(c)\n+ +d",
		"return /re/ .x":    "return/re/.x",
		"/*! MIT */\nx = 1": "/*! MIT */\nx=1",
	} {
		if got := JS(in); got != want {
			t.Errorf("JS(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}
