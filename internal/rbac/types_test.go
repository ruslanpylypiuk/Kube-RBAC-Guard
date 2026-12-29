package rbac

import "testing"

func TestParseUser(t *testing.T) {
	tests := map[string]Subject{
		"system:serviceaccount:kube-system:coredns": {Kind: KindServiceAccount, Namespace: "kube-system", Name: "coredns"},
		"system:serviceaccount:a:b:c":               {Kind: KindUser, Name: "system:serviceaccount:a:b:c"},
		"system:serviceaccount:a":                   {Kind: KindUser, Name: "system:serviceaccount:a"},
		"system:serviceaccount::b":                  {Kind: KindUser, Name: "system:serviceaccount::b"},
		"system:serviceaccounts:a":                  {Kind: KindUser, Name: "system:serviceaccounts:a"},
		"system:node:worker-1":                      {Kind: KindUser, Name: "system:node:worker-1"},
		"alice@example.com":                         {Kind: KindUser, Name: "alice@example.com"},
	}
	for in, want := range tests {
		if got := ParseUser(in); got != want {
			t.Errorf("ParseUser(%q) = %+v, want %+v", in, got, want)
		}
	}
}
