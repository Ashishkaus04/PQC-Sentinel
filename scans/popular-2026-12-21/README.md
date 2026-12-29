# Popular Python projects scan, December 2026

pqc-sentinel 0.1.4 run over 29 well-known Python projects. Each project was cloned at the commit in the table and scanned from its root with:

```
PYTHONHASHSEED=0 pqc-sentinel scan . --exclude-tests --json <name>.json --sarif <name>.sarif
```

Default rule-based classifier, Python 3.13. `PYTHONHASHSEED` was fixed only to avoid a known slowdown on one project; it does not change the output.

## Files

- `json/<name>.json`: the full report for each project (every finding with file, line, algorithm, migration class and the rule that chose it). `root` is the project name and `source` gives the repository and commit.
- `sarif/<name>.sarif`: the same findings in SARIF 2.1.0. Paths resolve against the project's GitHub tree at the scanned commit.
- `clone_repos.sh`: clones all 29 projects at these commits, so the scan can be repeated.

## Results

| Project | Commit | Files scanned | Findings | change_code | upgrade_library | blocked_protocol | needs_review | already_hybrid |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [salt](https://github.com/saltstack/salt) | [e1670d3](https://github.com/saltstack/salt/tree/e1670d300d2f121ffe65eb6e862a489d19a33924) | 1049 | 104 | 65 | 21 | 1 | 17 | 0 |
| [authlib](https://github.com/authlib/authlib) | [463ff2b](https://github.com/authlib/authlib/tree/463ff2b3bd332bfabe92e188242820818d38b84a) | 249 | 74 | 26 | 39 | 9 | 0 | 0 |
| [twisted](https://github.com/twisted/twisted) | [d0d9334](https://github.com/twisted/twisted/tree/d0d9334ecf88e1e5c30168864893856027da43d2) | 675 | 51 | 25 | 0 | 9 | 14 | 3 |
| [paramiko](https://github.com/paramiko/paramiko) | [e930732](https://github.com/paramiko/paramiko/tree/e93073265bd7d3347ccf9f04fc1d37708edf5ea2) | 46 | 40 | 18 | 0 | 18 | 0 | 4 |
| [asyncssh](https://github.com/ronf/asyncssh) | [6e7b7ef](https://github.com/ronf/asyncssh/tree/6e7b7ef2e541096a782b804644958a5340cdbdd0) | 109 | 38 | 22 | 1 | 13 | 2 | 0 |
| [certbot](https://github.com/certbot/certbot) | [e615fe9](https://github.com/certbot/certbot/tree/e615fe96b7e0e805fdb4ca352d2e8d9fcc1ee817) | 237 | 34 | 0 | 0 | 30 | 4 | 0 |
| [python-jose](https://github.com/mpdavis/python-jose) | [018b310](https://github.com/mpdavis/python-jose/tree/018b310ddb8b50dcfd09a0c152117835a21dd656) | 17 | 34 | 30 | 0 | 4 | 0 | 0 |
| [pyjwt](https://github.com/jpadilla/pyjwt) | [0d231bf](https://github.com/jpadilla/pyjwt/tree/0d231bfe088fc9af9a102ad04533daa50cbb2ac5) | 13 | 26 | 26 | 0 | 0 | 0 | 0 |
| [dnspython](https://github.com/rthalley/dnspython) | [8b9dc46](https://github.com/rthalley/dnspython/tree/8b9dc46a0e2c9ec6113694a454d03eb259220778) | 193 | 24 | 0 | 0 | 21 | 3 | 0 |
| [google-auth-library-python](https://github.com/googleapis/google-auth-library-python) | [2ea24b0](https://github.com/googleapis/google-auth-library-python/tree/2ea24b03436765fa3cf279ce148482ff6332136b) | 98 | 23 | 0 | 0 | 23 | 0 | 0 |
| [pyopenssl](https://github.com/pyca/pyopenssl) | [edd41a0](https://github.com/pyca/pyopenssl/tree/edd41a01e7853958afe578df97198400fc13c80f) | 10 | 20 | 0 | 10 | 0 | 10 | 0 |
| [pysaml2](https://github.com/IdentityPython/pysaml2) | [2fb5b50](https://github.com/IdentityPython/pysaml2/tree/2fb5b50ad348e31f4847252c80261b89ccd9f053) | 150 | 19 | 0 | 0 | 19 | 0 | 0 |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy) | [ea51194](https://github.com/mitmproxy/mitmproxy/tree/ea511942c7c154cc50ea567546bc503ecac8684c) | 331 | 18 | 1 | 4 | 0 | 13 | 0 |
| [sigstore-python](https://github.com/sigstore/sigstore-python) | [c98a5c4](https://github.com/sigstore/sigstore-python/tree/c98a5c4fa74492c9ba2db96f8c47c12adb8a9d05) | 31 | 17 | 0 | 0 | 17 | 0 | 0 |
| [python-tuf](https://github.com/theupdateframework/python-tuf) | [e7cfe11](https://github.com/theupdateframework/python-tuf/tree/e7cfe1104beb45a385158b115347ca98133f7dbe) | 26 | 15 | 0 | 15 | 0 | 0 | 0 |
| [py_webauthn](https://github.com/duo-labs/py_webauthn) | [c9ba2b7](https://github.com/duo-labs/py_webauthn/tree/c9ba2b7dad6b76bec89e44c76c8ed81fc43287bb) | 56 | 13 | 0 | 0 | 13 | 0 | 0 |
| [python3-saml](https://github.com/SAML-Toolkits/python3-saml) | [b1cdd1c](https://github.com/SAML-Toolkits/python3-saml/tree/b1cdd1c2a8a1165a9af1a0fbcb44ed0f448b3652) | 30 | 13 | 0 | 0 | 13 | 0 | 0 |
| [ansible](https://github.com/ansible/ansible) | [439ded1](https://github.com/ansible/ansible/tree/439ded179564fd24b76b811545d57002da06a64e) | 599 | 10 | 5 | 3 | 0 | 2 | 0 |
| [urllib3](https://github.com/urllib3/urllib3) | [90afd7d](https://github.com/urllib3/urllib3/tree/90afd7d87cb348c16094cc24493971324be928a0) | 43 | 6 | 1 | 0 | 0 | 5 | 0 |
| [fabric](https://github.com/fabric/fabric) | [ded5189](https://github.com/fabric/fabric/tree/ded51893f02c33d2bc7c157624c44a039a952037) | 24 | 4 | 0 | 4 | 0 | 0 | 0 |
| [oauthlib](https://github.com/oauthlib/oauthlib) | [179287a](https://github.com/oauthlib/oauthlib/tree/179287a5f9067aac7b1c0d71c4c5e083ccbf58f2) | 79 | 4 | 0 | 1 | 3 | 0 | 0 |
| [botocore](https://github.com/boto/botocore) | [3f4323c](https://github.com/boto/botocore/tree/3f4323cf9a96bfd70417325eb910f59b4bcbd3e7) | 79 | 3 | 0 | 3 | 0 | 0 | 0 |
| [docker-py](https://github.com/docker/docker-py) | [5eb575b](https://github.com/docker/docker-py/tree/5eb575b01de0dee1e72294b4f70e02056eef331c) | 68 | 1 | 0 | 1 | 0 | 0 | 0 |
| [scrapy](https://github.com/scrapy/scrapy) | [d890731](https://github.com/scrapy/scrapy/tree/d890731bd74d2da560df5d1e77e7004400fc1e82) | 218 | 1 | 0 | 1 | 0 | 0 | 0 |
| [web3.py](https://github.com/ethereum/web3.py) | [507d31e](https://github.com/ethereum/web3.py/tree/507d31eb1ebf579a6f6866b563adfd5557d81e83) | 163 | 1 | 0 | 0 | 1 | 0 | 0 |
| [aiohttp](https://github.com/aio-libs/aiohttp) | [9129a46](https://github.com/aio-libs/aiohttp/tree/9129a460986afbe541518a23b724a19770c07e59) | 89 | 0 | 0 | 0 | 0 | 0 | 0 |
| [django](https://github.com/django/django) | [88a5954](https://github.com/django/django/tree/88a5954e4f3f97e2c19accc14a58ac1d9b2d9dfa) | 921 | 0 | 0 | 0 | 0 | 0 | 0 |
| [httpx](https://github.com/encode/httpx) | [e347fb5](https://github.com/encode/httpx/tree/e347fb5e93b91f7cf63a575f595f33db8d90fe20) | 23 | 0 | 0 | 0 | 0 | 0 | 0 |
| [requests](https://github.com/psf/requests) | [76dfda3](https://github.com/psf/requests/tree/76dfda3dbbe33933fa68700320ad889a3b97aa6a) | 22 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Total** | | **5,648** | **593** | **219** | **103** | **194** | **70** | **7** |

## Read this before quoting the numbers

- These are raw tool output, not hand-checked labels. A handful of findings are known false positives or carry the wrong algorithm name or class.
- On a separate test set of repositories the tool had never been tuned on, labeled by the tool's author, the detector found about 75% of the labeled uses with about 89% precision, and the rule-based migration class was right about 30% of the time. Treat the per-class split as rough.
- These 29 projects were also used to find and fix bugs between versions 0.1.0 and 0.1.4, so the tool fits them better than it fits new code.
- Counts are per call site, not per risk.
- A zero means nothing the tool can see. TLS negotiated inside OpenSSL is out of scope, and crypto behind a library the tool has no entry for is missed.
