package main

import (
	"flag"
	"log"
	"net/http"
	_ "net/http/pprof"
)

var pprofAddr = flag.String("pprof", "", "debug: serve net/http/pprof on this address (e.g. 127.0.0.1:6060)")

func startPprof() {
	if *pprofAddr == "" {
		return
	}
	go func() { log.Println(http.ListenAndServe(*pprofAddr, nil)) }()
}
