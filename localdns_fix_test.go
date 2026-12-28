package main

import (
	"bufio"
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// A connection lost while the IPv6 addresses are read is an error, not "no IPv6": otherwise
// the device's AAAA records would be removed. A device that answers with an error has none.
func TestReadAddressesIPv6(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trap    bool
		wantErr bool
	}{{"device without IPv6", true, false}, {"connection lost", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			c := &apiClient{conn: a, r: bufio.NewReader(a)}
			dev := &apiClient{conn: b, r: bufio.NewReader(b)}
			go func() {
				defer b.Close()
				_, _ = dev.readSentence() // /ip/address/print
				_ = dev.writeSentence([]string{"!re", "=address=192.0.2.1/24", "=interface=lan"})
				_ = dev.writeSentence([]string{"!done"})
				_, _ = dev.readSentence() // /ipv6/address/print
				if tc.trap {
					_ = dev.writeSentence([]string{"!trap", "=message=no such command prefix"})
					_ = dev.writeSentence([]string{"!done"})
				}
			}()
			got, err := readAddresses(c)
			if (err != nil) != tc.wantErr {
				t.Fatalf("addresses %v, error %v", got, err)
			}
			if !tc.wantErr && (len(got) != 1 || got[0].Address != "192.0.2.1") {
				t.Fatalf("addresses %v", got)
			}
		})
	}
}

// Removing a device with a local DNS record syncs the DNS servers right away.
func TestDeleteDeviceSyncsDNS(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{store: st, mgr: NewManager(st, dir)}
	if err := st.Update(func(c *Config) error {
		c.Routers = []*Router{
			{ID: "srv", Name: "dns"}, // not enrolled: the sync reports that instead of connecting
			{ID: "nas", Name: "nas", Manual: true, DNS: &DNSRecord{Name: "nas.example.com", Static: []string{"192.0.2.7"}}},
		}
		c.DNSServers = []*DNSServer{{RouterID: "srv"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("DELETE", "/api/routers/nas", strings.NewReader("{}"))
	r.SetPathValue("id", "nas")
	r = r.WithContext(context.WithValue(r.Context(), ctxUserKey{}, &User{Username: "admin"}))
	w := httptest.NewRecorder()
	a.deleteRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a.mgr.jobs.Wait()
	if st.Snapshot().dnsServer("srv").LastSync.IsZero() {
		t.Fatal("the DNS server wasn't synced after the device was removed")
	}
}
