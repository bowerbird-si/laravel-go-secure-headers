// Ported from bepsvpt/secure-headers 9.1.1 (MIT).

package secureheaders

import "testing"

func TestCSPPolicyVariants(t *testing.T) {
	// Each policy uses synthetic origins and payloads in the upstream test's directive order.
	cases := []struct {
		name, config, want string
	}{
		{
			name: "multi-source hosts",
			config: `{"csp": {"enable": true,
				"connect-src": {"self": true, "allow": ["host1.example.test", "host2.example.test"]},
				"default-src": {"self": true, "allow": ["host3.example.test"]},
				"font-src": {"self": true, "schemes": ["data:"], "allow": ["host4.example.test", "host1.example.test"]},
				"frame-src": {"self": true, "allow": ["host5.example.test"]},
				"img-src": {"self": true, "schemes": ["data:"], "allow": ["host6.example.test", "host7.example.test", "host8.example.test", "host9.example.test", "host1.example.test", "host10.example.test", "host11.example.test", "host12.example.test", "host13.example.test", "host14.example.test", "host15.example.test", "host5.example.test", "host16.example.test", "host2.example.test", "host17.example.test", "host18.example.test"]},
				"script-src": {"self": true, "unsafe-inline": true, "unsafe-eval": true, "schemes": ["data:"], "allow": ["host19.example.test", "host20.example.test", "host21.example.test", "host1.example.test", "host22.example.test", "host13.example.test", "host23.example.test", "host16.example.test", "host2.example.test", "host17.example.test"]},
				"style-src": {"self": true, "unsafe-inline": true, "allow": ["host24.example.test", "host1.example.test", "host23.example.test"]}
			}}`,
			want: `connect-src 'self' host1.example.test host2.example.test;` + " " +
				`default-src 'self' host3.example.test;` + " " +
				`font-src 'self' data: host4.example.test host1.example.test;` + " " +
				`frame-src 'self' host5.example.test;` + " " +
				`img-src 'self' data: host6.example.test host7.example.test host8.example.test host9.example.test host1.example.test host10.example.test host11.example.test host12.example.test host13.example.test host14.example.test host15.example.test host5.example.test host16.example.test host2.example.test host17.example.test host18.example.test;` + " " +
				`script-src 'self' 'unsafe-inline' 'unsafe-eval' data: host19.example.test host20.example.test host21.example.test host1.example.test host22.example.test host13.example.test host23.example.test host16.example.test host2.example.test host17.example.test;` + " " +
				`style-src 'self' 'unsafe-inline' host24.example.test host1.example.test host23.example.test`,
		},
		{
			name: "wildcard ancestor",
			config: `{"csp": {"enable": true,
				"frame-ancestors": {"self": true, "allow": ["https://*.host1.example.test"]}
			}}`,
			want: `frame-ancestors 'self' https://*.host1.example.test`,
		},
		{
			name: "same-origin ancestor",
			config: `{"csp": {"enable": true,
				"frame-ancestors": {"self": true}
			}}`,
			want: `frame-ancestors 'self'`,
		},
		{
			name: "dynamic script",
			config: `{"csp": {"enable": true,
				"base-uri": {"self": true},
				"object-src": {"none": true},
				"script-src": {"unsafe-eval": true, "strict-dynamic": true, "report-sample": true, "nonces": ["c2FtcGxlIG5vbmNlIDE="], "schemes": ["https:"]}
			}}`,
			want: `base-uri 'self';` + " " +
				`object-src 'none';` + " " +
				`script-src 'unsafe-eval' 'strict-dynamic' 'report-sample' https: 'nonce-c2FtcGxlIG5vbmNlIDE='`,
		},
		{
			name: "mixed content and upgrade",
			config: `{"csp": {"enable": true,
				"block-all-mixed-content": true,
				"upgrade-insecure-requests": true,
				"connect-src": {"self": true, "schemes": ["blob:"], "allow": ["*.host1.example.test", "*.host2.example.test", "*.host3.example.test", "*.host4.example.test", "*.host5.example.test:*", "host6.example.test", "host2.example.test", "https://host7.example.test:*", "ws://host8.example.test:*", "wss://*.host2.example.test:*"]},
				"default-src": {"self": true, "schemes": ["data:", "blob:"], "allow": ["*"]},
				"script-src": {"self": true, "unsafe-inline": true, "unsafe-eval": true, "schemes": ["blob:", "data:"], "allow": ["*.host4.example.test", "*.host2.example.test", "*.host3.example.test", "*.host9.example.test", "*.host10.example.test", "*.host5.example.test:*", "*.host11.example.test", "host12.example.test:*"]},
				"style-src": {"unsafe-inline": true, "schemes": ["data:", "blob:"], "allow": ["*"]}
			}}`,
			want: `connect-src 'self' blob: *.host1.example.test *.host2.example.test *.host3.example.test *.host4.example.test *.host5.example.test:* host6.example.test host2.example.test https://host7.example.test:* ws://host8.example.test:* wss://*.host2.example.test:*;` + " " +
				`default-src 'self' data: blob: *;` + " " +
				`script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: data: *.host4.example.test *.host2.example.test *.host3.example.test *.host9.example.test *.host10.example.test *.host5.example.test:* *.host11.example.test host12.example.test:*;` + " " +
				`style-src 'unsafe-inline' data: blob: *;` + " " +
				`block-all-mixed-content;` + " " +
				`upgrade-insecure-requests`,
		},
		{
			name: "deny by default",
			config: `{"csp": {"enable": true,
				"block-all-mixed-content": true,
				"base-uri": {"self": true},
				"connect-src": {"self": true, "allow": ["host1.example.test", "host2.example.test", "host3.example.test", "host4.example.test", "host5.example.test", "host6.example.test", "host7.example.test", "wss://host8.example.test", "host9.example.test", "host10.example.test"]},
				"default-src": {"none": true},
				"font-src": {"allow": ["host11.example.test"]},
				"form-action": {"self": true, "allow": ["host12.example.test", "host13.example.test"]},
				"frame-ancestors": {"none": true},
				"frame-src": {"allow": ["host14.example.test"]},
				"img-src": {"self": true, "schemes": ["data:"], "allow": ["*.host15.example.test", "host2.example.test", "host16.example.test", "host11.example.test", "host3.example.test", "host17.example.test", "host18.example.test"]},
				"manifest-src": {"self": true},
				"media-src": {"none": true},
				"script-src": {"allow": ["host11.example.test"]},
				"style-src": {"unsafe-inline": true, "allow": ["host11.example.test"]}
			}}`,
			want: `base-uri 'self';` + " " +
				`connect-src 'self' host1.example.test host2.example.test host3.example.test host4.example.test host5.example.test host6.example.test host7.example.test wss://host8.example.test host9.example.test host10.example.test;` + " " +
				`default-src 'none';` + " " +
				`font-src host11.example.test;` + " " +
				`form-action 'self' host12.example.test host13.example.test;` + " " +
				`frame-ancestors 'none';` + " " +
				`frame-src host14.example.test;` + " " +
				`img-src 'self' data: *.host15.example.test host2.example.test host16.example.test host11.example.test host3.example.test host17.example.test host18.example.test;` + " " +
				`manifest-src 'self';` + " " +
				`media-src 'none';` + " " +
				`script-src host11.example.test;` + " " +
				`style-src 'unsafe-inline' host11.example.test;` + " " +
				`block-all-mixed-content`,
		},
		{
			name: "relative report URI",
			config: `{"csp": {"enable": true,
				"report-uri": ["/report"],
				"base-uri": {"self": true},
				"object-src": {"none": true},
				"script-src": {"unsafe-inline": true, "unsafe-eval": true, "nonces": ["c2FtcGxlIG5vbmNlIDE="]}
			}}`,
			want: `base-uri 'self';` + " " +
				`object-src 'none';` + " " +
				`script-src 'unsafe-inline' 'unsafe-eval' 'nonce-c2FtcGxlIG5vbmNlIDE=';` + " " +
				`report-uri /report`,
		},
		{
			name: "cross-origin forms and frames",
			config: `{"csp": {"enable": true,
				"report-uri": ["https://host1.example.test/resource"],
				"block-all-mixed-content": true,
				"base-uri": {"self": true, "allow": ["https://*.host2.example.test"]},
				"connect-src": {"self": true, "allow": ["https://*.host3.example.test", "https://*.host4.example.test", "https://*.host5.example.test", "https://*.host6.example.test", "https://*.host7.example.test", "https://*.host2.example.test", "https://*.host8.example.test", "https://*.host9.example.test", "https://*.host10.example.test", "https://host11.example.test", "https://host12.example.test", "https://host13.example.test"]},
				"default-src": {"self": true, "allow": ["https://*.host2.example.test", "https://*.host8.example.test"]},
				"font-src": {"self": true, "schemes": ["data:"], "allow": ["https://*.host2.example.test", "https://*.host8.example.test", "https://host14.example.test"]},
				"form-action": {"self": true, "allow": ["https://*.host2.example.test", "https://*.host9.example.test", "https://*.host5.example.test", "https://host15.example.test"]},
				"frame-ancestors": {"self": true, "allow": ["https://*.host2.example.test"]},
				"frame-src": {"self": true, "allow": ["https://*.host3.example.test", "https://*.host2.example.test", "https://*.host8.example.test", "https://host16.example.test", "https://host17.example.test", "https://host18.example.test"]},
				"img-src": {"self": true, "schemes": ["https:", "data:"]},
				"object-src": {"none": true},
				"script-src": {"self": true, "unsafe-inline": true, "unsafe-eval": true, "nonces": ["c2FtcGxlIG5vbmNlIDE="], "allow": ["https://*.host2.example.test", "https://*.host8.example.test", "https://host14.example.test"]},
				"style-src": {"self": true, "unsafe-inline": true, "allow": ["https://*.host2.example.test", "https://*.host8.example.test", "https://host14.example.test"]}
			}}`,
			want: `base-uri 'self' https://*.host2.example.test;` + " " +
				`connect-src 'self' https://*.host3.example.test https://*.host4.example.test https://*.host5.example.test https://*.host6.example.test https://*.host7.example.test https://*.host2.example.test https://*.host8.example.test https://*.host9.example.test https://*.host10.example.test https://host11.example.test https://host12.example.test https://host13.example.test;` + " " +
				`default-src 'self' https://*.host2.example.test https://*.host8.example.test;` + " " +
				`font-src 'self' data: https://*.host2.example.test https://*.host8.example.test https://host14.example.test;` + " " +
				`form-action 'self' https://*.host2.example.test https://*.host9.example.test https://*.host5.example.test https://host15.example.test;` + " " +
				`frame-ancestors 'self' https://*.host2.example.test;` + " " +
				`frame-src 'self' https://*.host3.example.test https://*.host2.example.test https://*.host8.example.test https://host16.example.test https://host17.example.test https://host18.example.test;` + " " +
				`img-src 'self' https: data:;` + " " +
				`object-src 'none';` + " " +
				`script-src 'self' 'unsafe-inline' 'unsafe-eval' 'nonce-c2FtcGxlIG5vbmNlIDE=' https://*.host2.example.test https://*.host8.example.test https://host14.example.test;` + " " +
				`style-src 'self' 'unsafe-inline' https://*.host2.example.test https://*.host8.example.test https://host14.example.test;` + " " +
				`block-all-mixed-content;` + " " +
				`report-uri https://host1.example.test/resource`,
		},
		{
			name: "reporting and script hashes",
			config: `{"csp": {"enable": true,
				"report-uri": ["https://host1.example.test/resource"],
				"child-src": {"self": true, "schemes": ["data:", "blob:"]},
				"connect-src": {"self": true, "schemes": ["blob:"]},
				"default-src": {"self": true},
				"frame-ancestors": {"none": true},
				"frame-src": {"self": true, "schemes": ["blob:"], "allow": ["https://host2.example.test"]},
				"img-src": {"schemes": ["http:", "https:", "data:", "blob:", "cid:"]},
				"object-src": {"self": true, "schemes": ["blob:"]},
				"script-src": {"self": true, "schemes": ["blob:"], "hashes": {"sha256": ["SzlFm3I3r3G5A5azOLqkExGdFKflZWhJHk9xIQDwwxQ="]}},
				"style-src": {"self": true, "unsafe-inline": true}
			}}`,
			want: `child-src 'self' data: blob:;` + " " +
				`connect-src 'self' blob:;` + " " +
				`default-src 'self';` + " " +
				`frame-ancestors 'none';` + " " +
				`frame-src 'self' blob: https://host2.example.test;` + " " +
				`img-src http: https: data: blob: cid:;` + " " +
				`object-src 'self' blob:;` + " " +
				`script-src 'self' blob: 'sha256-SzlFm3I3r3G5A5azOLqkExGdFKflZWhJHk9xIQDwwxQ=';` + " " +
				`style-src 'self' 'unsafe-inline';` + " " +
				`report-uri https://host1.example.test/resource`,
		},
		{
			name: "multiple ancestor origins",
			config: `{"csp": {"enable": true,
				"frame-ancestors": {"self": true, "allow": ["https://host1.example.test", "https://host2.example.test"]}
			}}`,
			want: `frame-ancestors 'self' https://host1.example.test https://host2.example.test`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := FromJSON([]byte(tc.config))
			if err != nil {
				t.Fatal(err)
			}
			if got := policy.HeaderMap()["Content-Security-Policy"]; got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
