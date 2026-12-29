package exposure

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The same vectors are checked by tests/test_exposure.py against the Python implementation.
func vectors(t *testing.T, into any) {
	t.Helper()
	raw, err := os.ReadFile("../../../policies/conformance/exposure.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// plain sends a value through JSON so that []int and []any compare equal.
func plain(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func compare(t *testing.T, got, want map[string]any) {
	t.Helper()
	all := plain(t, got).(map[string]any)
	for key, value := range want {
		if !reflect.DeepEqual(all[key], value) {
			t.Errorf("%s = %v, want %v", key, all[key], value)
		}
	}
}

func TestSharedS3Vectors(t *testing.T) {
	var file struct {
		S3 []struct {
			Name   string
			Config map[string]any
			Want   map[string]any
		}
	}
	vectors(t, &file)
	if len(file.S3) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.S3 {
		t.Run(v.Name, func(t *testing.T) { compare(t, S3(v.Config), v.Want) })
	}
}

func TestSharedNetworkVectors(t *testing.T) {
	var file struct {
		Network []struct {
			Name  string
			Rules []struct {
				Access   string
				Priority int
				Protocol string
				From     *int `json:"from_port"`
				To       *int `json:"to_port"`
				Sources  []string
			}
			Want map[string]any
		}
	}
	vectors(t, &file)
	if len(file.Network) == 0 {
		t.Fatal("no vectors")
	}
	port := func(p *int) int {
		if p == nil {
			return -1
		}
		return *p
	}
	for _, v := range file.Network {
		t.Run(v.Name, func(t *testing.T) {
			var rules []Rule
			for _, r := range v.Rules {
				if r.Access == "" {
					r.Access = "allow"
				}
				rules = append(rules, Rule{Access: r.Access, Priority: r.Priority, Protocol: r.Protocol, From: port(r.From), To: port(r.To), Sources: r.Sources})
			}
			compare(t, Network(rules), v.Want)
		})
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{{"s3:*", "s3:getobject", true}, {"s3:get?bject", "s3:getobject", true}, {"*", "", true}, {"s3:get", "s3:getobject", false}, {"*a*b", "xaxxb", true}, {"a*b*c", "abxbd", false}} {
		if Glob(c.pattern, c.s) != c.want {
			t.Errorf("Glob(%q, %q) = %v", c.pattern, c.s, !c.want)
		}
	}
}

func TestWorldCIDR(t *testing.T) {
	for cidr, want := range map[string]bool{"0.0.0.0/0": true, "::/0": true, "*": true, "Internet": true, "10.0.0.0/8": false, "203.0.113.0/24": false, "": false} {
		if WorldCIDR(cidr) != want {
			t.Errorf("WorldCIDR(%q) = %v", cidr, !want)
		}
	}
}
