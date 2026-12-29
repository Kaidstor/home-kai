package dns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// PresentTXT returns the exact record ID so cleanup never deletes another challenge.
func (t *Timeweb) PresentTXT(ctx context.Context, fqdn, value string) (int64, error) {
	sub, err := t.subdomain(fqdn)
	if err != nil {
		return 0, err
	}
	var out struct {
		Record struct {
			ID int64 `json:"id"`
		} `json:"dns_record"`
	}
	err = t.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/domains/%s/dns-records", t.Zone),
		map[string]any{"type": "TXT", "value": value, "subdomain": sub, "ttl": 600}, &out)
	if err != nil {
		return 0, err
	}
	if out.Record.ID == 0 {
		return 0, fmt.Errorf("timeweb: TXT creation returned no record ID")
	}
	return out.Record.ID, nil
}

func (t *Timeweb) DeleteTXT(ctx context.Context, fqdn string, id int64) error {
	if _, err := t.subdomain(fqdn); err != nil {
		return err
	}
	if id <= 0 {
		return fmt.Errorf("timeweb: invalid TXT record ID")
	}
	// TXT records stay in the zone namespace, unlike per-fqdn A records.
	err := t.do(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/domains/%s/dns-records/%d", t.Zone, id), nil, nil)
	if errors.Is(err, errTwNotFound) {
		return nil
	}
	return err
}
