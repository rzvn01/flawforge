package main

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// helper runs the small commands that Docker and Kubernetes call in the image, which has no shell and no other
// program. It returns false when args ask for no command: then the app starts.
//
//	flawforge health      asks the running app for /health; exit code 0 when it answers with 200
//	flawforge sleep 5     waits; the chart uses it before a pod stops
func helper(args []string, getenv func(string) string, errors io.Writer) (code int, ran bool) {
	if len(args) == 0 {
		return 0, false
	}
	err := fmt.Errorf("unknown command %q; known are health, sleep SECONDS and assistant", args[0])
	switch {
	case args[0] == "health" && len(args) == 1:
		err = health(getenv("PORT"))
	case args[0] == "sleep" && len(args) == 2:
		var seconds int
		if seconds, err = strconv.Atoi(args[1]); err == nil {
			time.Sleep(time.Duration(seconds) * time.Second)
		}
	}
	if err != nil {
		fmt.Fprintln(errors, err)
		return 1, true
	}
	return 0, true
}

func health(port string) error {
	if port == "" {
		port = "4317"
	}
	// No proxy: the app is in the same container.
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := client.Get("http://127.0.0.1:" + port + "/health")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("/health answered %s", res.Status)
	}
	return nil
}
