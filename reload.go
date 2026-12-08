package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func (s *server) load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	rs, err := parseRecords(f)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(rs.apps) > 0 && !s.webIP.IsValid() {
		return fmt.Errorf("%s lists web apps, but dnsd was started without -http to serve them", path)
	}
	rs.stamp = stampOf(fi)
	s.records.Store(rs)

	apps := ""
	if len(rs.apps) > 0 {
		apps = fmt.Sprintf(" and %d web apps", len(rs.apps))
	}
	log.Printf("[INFO] DNS [OK] loaded %d names%s from %s", len(rs.addrs), apps, path)
	return nil
}

// watch reloads the records when the file changes or on SIGHUP; a broken edit
// never takes the server down: last good records keep being served
func (s *server) watch(path string) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	last := s.records.Load().stamp // version actually loaded, so no edit slips through
	for {
		select {
		case <-hup:
		case <-time.After(2 * time.Second):
			if fileStamp(path) == last {
				continue
			}
			time.Sleep(250 * time.Millisecond) // let the editor finish writing
		}
		last = fileStamp(path)
		if err := s.load(path); err != nil {
			log.Printf("[ERROR] DNS failed to reload, still serving the previous records: %v", err)
		}
	}
}

// fileStamp tells file versions apart: modification time and size
func fileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return stampOf(fi)
}

func stampOf(fi os.FileInfo) string {
	return fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
}
