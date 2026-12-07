package main

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeCollectionWriter struct {
	calls []collectionWriteCall
	err   error
}

type collectionWriteCall struct {
	mount string
	path  string
	cas   int
	data  map[string]any
}

func (f *fakeCollectionWriter) WriteCollectionCAS(_ context.Context, mount, path string, cas int, data map[string]any) error {
	f.calls = append(f.calls, collectionWriteCall{mount: mount, path: path, cas: cas, data: data})
	return f.err
}

func TestValidateCollectionRecord(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	cases := []struct {
		name    string
		req     collectionRecordRequest
		wantErr bool
	}{
		{name: "valid semver", req: collectionRecordRequest{Version: "1.0.0", SHA256: validSHA}},
		{name: "valid prerelease", req: collectionRecordRequest{Version: "0.1.0-alpha.1", SHA256: validSHA}},
		{name: "valid build metadata", req: collectionRecordRequest{Version: "2.3.4+build.1", SHA256: validSHA}},
		{name: "reject v prefix", req: collectionRecordRequest{Version: "v1.0.0", SHA256: validSHA}, wantErr: true},
		{name: "reject leading zero", req: collectionRecordRequest{Version: "01.0.0", SHA256: validSHA}, wantErr: true},
		{name: "reject partial semver", req: collectionRecordRequest{Version: "1.0", SHA256: validSHA}, wantErr: true},
		{name: "reject path traversal", req: collectionRecordRequest{Version: "../escape", SHA256: validSHA}, wantErr: true},
		{name: "reject empty version", req: collectionRecordRequest{Version: "", SHA256: validSHA}, wantErr: true},
		{name: "reject uppercase sha256", req: collectionRecordRequest{Version: "1.0.0", SHA256: strings.Repeat("A", 64)}, wantErr: true},
		{name: "reject short sha256", req: collectionRecordRequest{Version: "1.0.0", SHA256: strings.Repeat("a", 63)}, wantErr: true},
		{name: "reject long sha256", req: collectionRecordRequest{Version: "1.0.0", SHA256: strings.Repeat("a", 65)}, wantErr: true},
		{name: "reject non-hex sha256", req: collectionRecordRequest{Version: "1.0.0", SHA256: strings.Repeat("g", 64)}, wantErr: true},
		{name: "reject empty sha256", req: collectionRecordRequest{Version: "1.0.0", SHA256: ""}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCollectionRecord(tc.req)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %+v, got nil", tc.req)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %+v, got %v", tc.req, err)
			}
		})
	}
}

func TestRecordCollectionSHA256WritesCASZero(t *testing.T) {
	validSHA := strings.Repeat("0123456789abcdef", 4)
	writer := &fakeCollectionWriter{}
	req := collectionRecordRequest{Version: "1.2.3", SHA256: validSHA}
	if err := recordCollectionSHA256(context.Background(), writer, req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(writer.calls) != 1 {
		t.Fatalf("expected 1 write call, got %d", len(writer.calls))
	}
	call := writer.calls[0]
	if call.mount != "registry" || call.path != "platform/collections/1.2.3" || call.cas != 0 {
		t.Fatalf("unexpected write target: %+v", call)
	}
	if call.data["version"] != "1.2.3" || call.data["sha256"] != validSHA {
		t.Fatalf("unexpected payload: %+v", call.data)
	}
}

func TestRecordCollectionSHA256InvalidInputSkipsWriter(t *testing.T) {
	validSHA := strings.Repeat("0123456789abcdef", 4)
	writer := &fakeCollectionWriter{}
	err := recordCollectionSHA256(context.Background(), writer, collectionRecordRequest{Version: "v1.2.3", SHA256: validSHA})
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	if len(writer.calls) != 0 {
		t.Fatalf("expected 0 write calls on invalid input, got %d", len(writer.calls))
	}
}

func TestRecordCollectionSHA256PropagatesWriterError(t *testing.T) {
	validSHA := strings.Repeat("0123456789abcdef", 4)
	wantErr := errors.New("cas conflict")
	writer := &fakeCollectionWriter{err: wantErr}
	err := recordCollectionSHA256(context.Background(), writer, collectionRecordRequest{Version: "1.2.3", SHA256: validSHA})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}

func TestNewRegistryCmd(t *testing.T) {
	a := &app{}
	cmd := a.newRegistryCmd()
	sub, _, err := cmd.Find([]string{"record-collection"})
	if err != nil || sub == nil || sub.Name() != "record-collection" {
		t.Fatalf("expected record-collection subcommand, got sub=%v err=%v", sub, err)
	}
	if sub.Flags().Lookup("version") == nil {
		t.Fatal("expected --version flag on record-collection")
	}
	if sub.Flags().Lookup("sha256") == nil {
		t.Fatal("expected --sha256 flag on record-collection")
	}
}

func TestRecordCollectionThroughFakeVaultProxy(t *testing.T) {
	a, vault, _ := newIssuedTokensApp(t, nil)
	sha := strings.Repeat("a", 64)
	a.in = bufio.NewReader(strings.NewReader("1.2.3\n" + sha + "\n"))
	if err := a.recordCollectionInteractive(context.Background()); err != nil {
		t.Fatalf("recordCollectionInteractive: %v", err)
	}
	got := vault.secrets["registry/platform/collections/1.2.3"]
	if got["version"] != "1.2.3" || got["sha256"] != sha {
		t.Fatalf("unexpected stored collection record: %+v", got)
	}
}
