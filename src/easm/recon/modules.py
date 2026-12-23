"""What BBOT 3.1.1 says about its own modules. Check it again with a new BBOT; tests/test_scan_gate.py compares."""

# BBOT modules that send attack-like requests, and those that send very many.
INVASIVE = frozenset('dotnetnuke generic_ssrf legba lightfuzz medusa nowafpls nuclei telerik trufflehog'.split())
LOUD = frozenset('bypass403 dnsbrute dnsbrute_mutations dotnetnuke host_header iis_shortnames ipneighbor legba '
                 'lightfuzz medusa nuclei paramminer_cookies paramminer_getparams paramminer_headers portscan telerik '
                 'url_manipulation virtualhost wafw00f webbrute webbrute_shortnames'.split())
