module example.test/adbind-dns-consumer

go 1.26.12

require (
	github.com/otuschhoff/adkit v0.0.0
	golang.org/x/net v0.65.0
)

replace github.com/otuschhoff/adkit => ../../..
