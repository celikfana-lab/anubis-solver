// A local CrowdSec challenge gate for the end-to-end test.
//
// It imports the real pkg/appsec/challenge package, serves the challenge page,
// validates submissions, and puts /protected behind a valid challenge cookie.
// Build it with tests/run-crowdsec-gate.sh; it is not part of the library.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/appsec/challenge"
)

func main() {
	difficulty := 12
	if len(os.Args) > 1 {
		fmt.Sscanf(os.Args[1], "%d", &difficulty)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	ctx := context.Background()
	rt, err := challenge.NewChallengeRuntime(ctx,
		challenge.WithMasterSecret(secret),
		challenge.WithRotationInterval(5*time.Minute),
		challenge.WithMaxLiveEpochs(3),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer rt.Close(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie(challenge.ChallengeCookieName); err == nil {
			if _, err := rt.ValidCookie(ck, r.UserAgent()); err == nil {
				io.WriteString(w, "welcome\n")
				return
			}
		}
		page, err := rt.GetChallengePage(ctx, r.UserAgent(), difficulty, nil)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
	})
	mux.HandleFunc(challenge.ChallengeSubmitPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "post only", 405)
			return
		}
		body, _ := io.ReadAll(r.Body)
		ck, fp, diff, err := rt.ValidateChallengeResponse(r, body)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			log.Printf("submit failed: %v", err)
			io.WriteString(w, `{"status":"failed"}`)
			return
		}
		w.Header().Add("Set-Cookie", ck.String())
		log.Printf("submit ok difficulty=%d fsid=%q ua=%q", diff, fp.FSID, r.UserAgent())
		io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(challenge.ChallengeCookieName)
		if err != nil {
			http.Error(w, "no challenge cookie", 403)
			return
		}
		data, err := rt.ValidCookie(ck, r.UserAgent())
		if err != nil {
			http.Error(w, "bad cookie: "+err.Error(), 403)
			return
		}
		fmt.Fprintf(w, "ok difficulty=%d\n", data.PowDifficulty)
	})
	addr := "127.0.0.1:8925"
	log.Printf("crowdsec challenge harness on http://%s (difficulty %d)", addr, difficulty)
	log.Fatal(http.ListenAndServe(addr, mux))
}
