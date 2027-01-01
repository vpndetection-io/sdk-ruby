# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 5.4.2 are described by their release commits.

## 6.5.2 - 2027-01-01

### Fixes

- Keep API keys out of Rails JSON and visitor addresses out of client logs ([`ad6249e`](https://github.com/vpndetection-io/sdk-ruby/commit/ad6249e89097fb44cceec9010ae58b66e6012551))
- Hide the key when you print an API key response ([`9bb033b`](https://github.com/vpndetection-io/sdk-ruby/commit/9bb033b69f79aa12a33f966a2ddf1b42a54e7d61))
- Keep crawler headers within 1,024 bytes after conversion to UTF-8 ([`8f0487b`](https://github.com/vpndetection-io/sdk-ruby/commit/8f0487ba95163a2178bafaa9b70be35de33e2816))
- Ignore empty alternatives in a block condition and reject an empty list of conditions ([`adc2f17`](https://github.com/vpndetection-io/sdk-ruby/commit/adc2f17a2325353d30234a71a7ac9d6e887c8b65))
- Looking up a private address leaves your string mutable ([`12e70cb`](https://github.com/vpndetection-io/sdk-ruby/commit/12e70cb3d97a72904a81d46fde4943a88b7ae862))
- Keep the prefix on an IPAddr so a network cannot be mistaken for its first address ([`86d1b76`](https://github.com/vpndetection-io/sdk-ruby/commit/86d1b76c9ed625e545bc44f92a96aca81cdb55f9))
- Refuse port 0 when you set the base URL ([`b0b9680`](https://github.com/vpndetection-io/sdk-ruby/commit/b0b968065098a5ce374b3b25622c62d76581e5ea))
- Send API key expiry times with the offset and fractional seconds you set ([`0660331`](https://github.com/vpndetection-io/sdk-ruby/commit/066033104547a7f55ab43ec811734f5adb1e7a79))
- Recognize five more crawlers when you use allow_bots ([`df09f15`](https://github.com/vpndetection-io/sdk-ruby/commit/df09f151ee47b63cad5d29c9cab300ba9fe425ff))

## 6.5.1 - 2026-12-29

### Fixes

- Keep the tokens in the to_json of a TokenResponse and a DeviceAuthorization ([`f991e17`](https://github.com/vpndetection-io/sdk-ruby/commit/f991e17e2555b219e71c7e6068b3c6bc5b16f039))
- Refuse an api_key or base_url in an unusable encoding with an ArgumentError ([`67c8054`](https://github.com/vpndetection-io/sdk-ruby/commit/67c8054b59731888a03624388058892b0acbb0ed))
- Refuse a base URL whose port is past 65535 ([`67610bf`](https://github.com/vpndetection-io/sdk-ruby/commit/67610bf36bf3a40150d496bbd7d50e456444c5e5))
- Refuse a base URL with an @ after its host ([`83fe0a4`](https://github.com/vpndetection-io/sdk-ruby/commit/83fe0a40af6eebb9956fb8ede2f8e79113504a65))
- Middleware: read a visitor's address a proxy wrote with its port ([`a069b60`](https://github.com/vpndetection-io/sdk-ruby/commit/a069b60fb3b5b71a4849d37646cc3a0f12aa34a9))
- Middleware: recognize three more crawlers ([`5b44398`](https://github.com/vpndetection-io/sdk-ruby/commit/5b4439899da2e1921cad8396d6d12ac6916ec56f))

## 6.5.0 - 2026-12-28

### Features

- Spec 2026.12.28: resproxy and mobproxy say how the address matched ([`d402cbe`](https://github.com/vpndetection-io/sdk-ruby/commit/d402cbe8cb8366d8b05e5c1753d9bba0e228d302))

### Fixes

- Keep the device code out of a printed DeviceAuthorization ([`13fd587`](https://github.com/vpndetection-io/sdk-ruby/commit/13fd587f9933adcc782332311432dbfdac8ac595))
- Keep the tokens and the API key out of a printed TokenResponse ([`b59b420`](https://github.com/vpndetection-io/sdk-ruby/commit/b59b42057bcc02de56488bdbbde52aab50c9f60d))
- Refuse a base URL that is no http(s) URL with an ArgumentError ([`a2088ca`](https://github.com/vpndetection-io/sdk-ruby/commit/a2088cae267a7ef21a61fbe7404087d7abab45b1))
- Take UTF-16 and other wide text without raising an encoding error ([`2845ca2`](https://github.com/vpndetection-io/sdk-ruby/commit/2845ca2d7c7a6d15a1001353e9d6c36af21627df))
- Raise network, not server_error, for a download redirect that leads nowhere ([`dd60fd5`](https://github.com/vpndetection-io/sdk-ruby/commit/dd60fd50bd0ff97b0281741844cf7d1ba068cf3f))
- Refuse a download redirect that is no whole http(s) URL ([`396fc1a`](https://github.com/vpndetection-io/sdk-ruby/commit/396fc1a2aa1e5685de972a4c0c5aae5e558e629b))
- Keep over-long batch lines from failing the addresses sent with them ([`809bd89`](https://github.com/vpndetection-io/sdk-ruby/commit/809bd89182c1f5c5627d8847dbb808cda86e64f2))
- Middleware: recognize five more crawlers ([`99df932`](https://github.com/vpndetection-io/sdk-ruby/commit/99df932eb0466666aa2219ff85cceca2afaf9d1d))

## 6.4.1 - 2026-12-27

### Fixes

- Middleware: log an error when a lookup answers 404, a wrong base URL ([`488020a`](https://github.com/vpndetection-io/sdk-ruby/commit/488020a46ac52018af1fa41c6b1c04cbf9f0b7ed))
- Refuse an answer missing a field that may be null, such as a key's expires ([`6d8f916`](https://github.com/vpndetection-io/sdk-ruby/commit/6d8f916a2703dc6806d43f22504bb3bf3fe0ed63))
- Keep a signed download link out of a database error's cause ([`9706a4f`](https://github.com/vpndetection-io/sdk-ruby/commit/9706a4f5161d8a615a141716db0e0e259d4722bd))
- Leave a base URL holding a login out of the error that refuses it ([`d907f37`](https://github.com/vpndetection-io/sdk-ruby/commit/d907f3718e78e658d0723fd0bb6a31bc4f179733))
- Batch: keep the text of an agent tagged US-ASCII or UTF-7 ([`baea9f7`](https://github.com/vpndetection-io/sdk-ruby/commit/baea9f7199d186610dd35a620e22d9960ab0dd03))
- Middleware: recognize 4 more crawlers ([`5155c96`](https://github.com/vpndetection-io/sdk-ruby/commit/5155c96354cdb03239e7875c5e1eaf8e45e8d3e5))

## 6.4.0 - 2026-12-26

### Features

- Middleware: say when a crawler's agent was withheld from the lookup ([`990b38e`](https://github.com/vpndetection-io/sdk-ruby/commit/990b38ee4e95dfc9ec5be8d43adcaf4a17e309a8))

### Fixes

- Refuse a lookup answer holding a null inside an object, such as vpn.provider ([`faa17e8`](https://github.com/vpndetection-io/sdk-ruby/commit/faa17e81849e5df14b3515a871796b5e0c10dabf))
- Middleware: recognize 8 more crawlers ([`2a0be32`](https://github.com/vpndetection-io/sdk-ruby/commit/2a0be32dad7263d13c1fcef6a2e9c26ec6f4ee62))

## 6.3.0 - 2026-12-25

### Fixes

- Refuse text that is no IP address in lookup, with nothing sent ([`fec6206`](https://github.com/vpndetection-io/sdk-ruby/commit/fec620673b8ab5f1eaf191ec893d1194018bec2a))
- Refuse a lookup answer holding a null member, such as vpn or web ([`793c1b9`](https://github.com/vpndetection-io/sdk-ruby/commit/793c1b94fdd0717fd74b13e9578432428340ae75))
- Read a `::` before five groups and a dotted tail as the address it is ([`7f49a0d`](https://github.com/vpndetection-io/sdk-ruby/commit/7f49a0d66fe69504a27812f83fdf8706b1b80c37))
- Middleware: the used-up quota's log line says a refusal under fail_closed ([`3b01945`](https://github.com/vpndetection-io/sdk-ruby/commit/3b01945bafe385b94a7c729e6a95f6d8a590a2dc))
- Middleware: recognize 7 more crawlers ([`5c1681f`](https://github.com/vpndetection-io/sdk-ruby/commit/5c1681f91ec5dff2041f95d682fea03a7fd20aab))

## 6.2.0 - 2026-12-24

### Features

- Middleware: log a refused key and a failed lookup, and warn of a missing key ([`d9f1b10`](https://github.com/vpndetection-io/sdk-ruby/commit/d9f1b10429f632cac7132744858b0be71eaece83))
- Middleware: match a Symbol or a Range in a block condition, refuse the rest ([`5d70777`](https://github.com/vpndetection-io/sdk-ruby/commit/5d7077767da9d0c37c82a87d56366317e33a2e7d))

### Fixes

- Raise VPNDetection::Error, not retried, in a process forked after a request ([`3a9ed3e`](https://github.com/vpndetection-io/sdk-ruby/commit/3a9ed3ed4aa51eb25f061512e70f4b95fcf76671))
- Middleware: cut a long User-Agent to the 1,024 bytes the API reads ([`d3931bc`](https://github.com/vpndetection-io/sdk-ruby/commit/d3931bc299b16f06c2ab1a88f701b095bdb8303e))
- Middleware: warn of a condition on a member inside an object the plan lacks ([`fb43623`](https://github.com/vpndetection-io/sdk-ruby/commit/fb43623f3a9704287e3e7f91d2033f88809e2ddb))
- Middleware: warn of a missing member inside a list of alternatives ([`9b420f2`](https://github.com/vpndetection-io/sdk-ruby/commit/9b420f27e8f996bd1875ad37c3fa1e988e5e94ec))
- Middleware: refuse an on_warn or logger that cannot be called, and read false as unset ([`e3b0093`](https://github.com/vpndetection-io/sdk-ruby/commit/e3b0093726cd435d9c27e4825291e70112a2871d))
- Answer an address or a User-Agent that is no UTF-8 without a raw error ([`c7200e2`](https://github.com/vpndetection-io/sdk-ruby/commit/c7200e2872e1e8e67e9375560412c296d0d419b1))
- Keep a prefix written with a zone refused ([`2fe1b7d`](https://github.com/vpndetection-io/sdk-ruby/commit/2fe1b7d0842aa374ab680a274e4b21076832bf3e))
- Wait out a batch's Retry-After with no request still in flight ([`a95cdf0`](https://github.com/vpndetection-io/sdk-ruby/commit/a95cdf03792935918078f52d57338ff04cc07965))
- Retry a batch answer whose results or errors is not an object ([`9488545`](https://github.com/vpndetection-io/sdk-ruby/commit/9488545c37e1a5760112b1a320648f55d0744c39))
- Retry a download redirect whose Location is empty ([`def3f98`](https://github.com/vpndetection-io/sdk-ruby/commit/def3f98f8743276305d56c149fe3ef7746125fe0))
- Leave the API key out of inspect ([`0ff34c3`](https://github.com/vpndetection-io/sdk-ruby/commit/0ff34c34ff6d5226f47cf6e82470b817c88f318d))
- Take the rc where an error answer's error is empty ([`aef207a`](https://github.com/vpndetection-io/sdk-ruby/commit/aef207a9047099352a49461d42f5b9074841b50d))
- Middleware: allow_bots sends the User-Agent of 8 more named crawlers ([`c1f4a2f`](https://github.com/vpndetection-io/sdk-ruby/commit/c1f4a2f8a22400f09ffef4ff866550dac693ad1a))

## 6.1.4 - 2026-12-23

### Fixes

- Middleware: allowBots remembers only a public address ([`2fbf8e2`](https://github.com/vpndetection-io/sdk-ruby/commit/2fbf8e292156ddf7dc15e62ecd46f32e1e767cda))
- Middleware: name a zoned address without its zone in the warning ([`17883a1`](https://github.com/vpndetection-io/sdk-ruby/commit/17883a16ebd38ae3ba17f45f0251226c406f1132))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`d50deeb`](https://github.com/vpndetection-io/sdk-ruby/commit/d50deeb03acb32e34d197e1ef823bce482f910e1))

## 6.1.3 - 2026-12-22

### Fixes

- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`7339191`](https://github.com/vpndetection-io/sdk-ruby/commit/7339191c913208ef5d364f9508a0cf7b4dcaf09c))
- Middleware: warn of a non-public client address once, whatever the address ([`46b8ee0`](https://github.com/vpndetection-io/sdk-ruby/commit/46b8ee0c02486258a91ea7fc478cc195cc535d18))
- Read a zoned address such as fe80::1%br-lan as the bogon it is ([`b80550f`](https://github.com/vpndetection-io/sdk-ruby/commit/b80550fe8c69407e14e312a657317e7400a7306c))
- Crawler terms: six more bots ([`b6a03af`](https://github.com/vpndetection-io/sdk-ruby/commit/b6a03af29512a2ab63ef5df300344ef13cbf2e47))
- Crawler terms: six more bots ([`b77b5f7`](https://github.com/vpndetection-io/sdk-ruby/commit/b77b5f7f823aab955c47ae8f3b4683fbbdfb274c))
- Crawler terms: seven more bots ([`f1a0760`](https://github.com/vpndetection-io/sdk-ruby/commit/f1a07607e1cae183f5b4a835c5942c86092710d2))
- Crawler terms: Adyen and AlertSite ([`7c0c1c2`](https://github.com/vpndetection-io/sdk-ruby/commit/7c0c1c2c306722b15c757703195368f14de376c3))
- Crawler terms: four more bots ([`1fe1ebb`](https://github.com/vpndetection-io/sdk-ruby/commit/1fe1ebb69ab579956ce77da0e4c92c7e48bf184a))
- Capped answer: say the organization's quota is used up ([`b94bf2f`](https://github.com/vpndetection-io/sdk-ruby/commit/b94bf2f696da0782006196534e89b1d2b6be5b97))
- Crawler terms: nine more bots ([`ec76fdf`](https://github.com/vpndetection-io/sdk-ruby/commit/ec76fdf97680a22200d3c96e1b93084d1fe8b5e0))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`569124a`](https://github.com/vpndetection-io/sdk-ruby/commit/569124a7f4cb64862e636dbcc65ba0520aa8bcde))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`5392234`](https://github.com/vpndetection-io/sdk-ruby/commit/539223492ac6d761e2d9ae6a2cfd23e6306c47b1))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`17868f4`](https://github.com/vpndetection-io/sdk-ruby/commit/17868f4720904dc6a155b43c45ccdf37231523f9))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`69f5fe7`](https://github.com/vpndetection-io/sdk-ruby/commit/69f5fe75f031c201971cc5b00dd150bd7a6723ec))
- Middleware: allow_bots sends the agents of 4 more crawlers ([`c719608`](https://github.com/vpndetection-io/sdk-ruby/commit/c7196082e80cf7bdef1de00c45d2aefd3606e625))
- Middleware: allow_bots sends the agents of 7 more crawlers ([`84e458f`](https://github.com/vpndetection-io/sdk-ruby/commit/84e458fd80a82e329a1f32424e86437a5a34d7dd))
- Cache: one entry for every spelling of an IPv6 address ([`24c8dd4`](https://github.com/vpndetection-io/sdk-ruby/commit/24c8dd4f1e91f240f7e0732da2dd7f548347d1b9))
- Middleware: allow_bots sends the agents of 9 more crawlers ([`c052146`](https://github.com/vpndetection-io/sdk-ruby/commit/c0521464d88856ef836ad67c3927a534474cefed))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`6fa8783`](https://github.com/vpndetection-io/sdk-ruby/commit/6fa8783aa93037bfc89d984ab0f8f1b33ce258c5))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`6900e93`](https://github.com/vpndetection-io/sdk-ruby/commit/6900e932a0817c8906a3c414eb47201befae0db5))

## 6.1.2 - 2026-12-08

### Fixes

- Middleware: warn of an option it does not read, naming the nearest one ([`45fdd70`](https://github.com/vpndetection-io/sdk-ruby/commit/45fdd70ba4dd5563072ef88d4c5721992abe68fa))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`6bc8781`](https://github.com/vpndetection-io/sdk-ruby/commit/6bc87810d7056030006f0b9485a87126078fe142))
- Middleware: allow_bots sends the agents of 36 more crawlers ([`1e994d4`](https://github.com/vpndetection-io/sdk-ruby/commit/1e994d4babf751e78701c8e161f12905ffa65a82))

## 6.1.1 - 2026-12-07

### Fixes

- Read a nil timeout as the default, and refuse a bad cache option or a batch concurrency of false ([`03fcde2`](https://github.com/vpndetection-io/sdk-ruby/commit/03fcde237211172e8d2833d53c6117dc2f8af8aa))
- Middleware: read nil timeout and retries as its own defaults, and refuse a condition that cannot work when built ([`5306e68`](https://github.com/vpndetection-io/sdk-ruby/commit/5306e6881926a42c035334eb478e612c5fbe2389))
- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`274c380`](https://github.com/vpndetection-io/sdk-ruby/commit/274c380e189a1bdeabb28af2bee0f5c56c9056e0))

## 6.1.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`a793cca`](https://github.com/vpndetection-io/sdk-ruby/commit/a793ccab481e35f458b963936366702c5c9b0e52))
- Middleware: log a spent quota (429 quota_exceeded) once a minute ([`086a32c`](https://github.com/vpndetection-io/sdk-ruby/commit/086a32c24e892973bfa5163939454425c1f639a9))

## 6.0.0 - 2026-11-29

### Breaking changes

- Raise quota_exceeded on an answer with cap_reached, and drop trial_expired ([`fdd7833`](https://github.com/vpndetection-io/sdk-ruby/commit/fdd78332d4900ebbc10bd521403c2f4776467987))
- Stop shipping the generated Authorization class ([`5bdaeac`](https://github.com/vpndetection-io/sdk-ruby/commit/5bdaeac7a8b37f536ccbfeb819486beaac833d7a))
- Drop vpn.method from the generated model and the docs ([`7ed7949`](https://github.com/vpndetection-io/sdk-ruby/commit/7ed7949d31f4cedd29c407a51ed93f664340470f))

### Features

- Middleware: a capped lookup fails open and is logged at error level, once a minute ([`b5f1511`](https://github.com/vpndetection-io/sdk-ruby/commit/b5f1511ce5336635bd5bbd6a8c1102a64373fc6b))

## 5.24.0 - 2026-11-29

### Features

- Spec 2026.11.28: read a lookup, my_ip and a batch entry that carry no is_vpn ([`7d5dbd4`](https://github.com/vpndetection-io/sdk-ruby/commit/7d5dbd4fdf8eef91848a03d2a20dddc643d0a7b6))

### Fixes

- Document is_vpn as absent from a free key's answer past its full answers for the day ([`f78946a`](https://github.com/vpndetection-io/sdk-ruby/commit/f78946a6737ea3fa1690e357032cfc9341f4e879))

## 5.23.1 - 2026-11-28

### Fixes

- Refuse a timeout past 2147483 seconds where it is set, never on the first call ([`30304e6`](https://github.com/vpndetection-io/sdk-ruby/commit/30304e6d973e7833f301f91bbf14b995aea4e2fb))
- Say a reduced answer can change as soon as the organization's trial, plan or cap does ([`8f16b23`](https://github.com/vpndetection-io/sdk-ruby/commit/8f16b2334a4e344f1c12c777d2f1bfd0249a9f9d))
- Spec 2026.11.27: the free plan's trial is a window, not a UTC day ([`c4a3451`](https://github.com/vpndetection-io/sdk-ruby/commit/c4a34513b177ad51f540ad4c86588f5cf4db0bb0))

## 5.23.0 - 2026-11-27

### Features

- Read a keyless answer without the AS's type ([`cf0ebe3`](https://github.com/vpndetection-io/sdk-ruby/commit/cf0ebe31f818ee1f6278af132d11b9b1ed38265e))

## 5.22.1 - 2026-11-26

### Fixes

- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`4da1308`](https://github.com/vpndetection-io/sdk-ruby/commit/4da130841d12d74cdfe8b4830591cc3fa67fb900))

## 5.22.0 - 2026-11-26

### Features

- Middleware: allow_bots sends only a crawler's User-Agent, at most four an address ([`e9f0003`](https://github.com/vpndetection-io/sdk-ruby/commit/e9f000312a3f230f411183c1959ced778c706789))

## 5.21.1 - 2026-11-25

### Fixes

- README: one paid plan, Data; the entitlement example names it ([`7e2d315`](https://github.com/vpndetection-io/sdk-ruby/commit/7e2d31569e3a7461f3992e740d29c40f89e8adc6))
- Spec 2026.11.25: doc comments name a paid plan, the entitlement example the Data plan ([`10b4789`](https://github.com/vpndetection-io/sdk-ruby/commit/10b47890c2ec9d006c032d6328f939d8c60a53b1))
- Doc comments name a paid plan, now that Data is the only one ([`6a484fe`](https://github.com/vpndetection-io/sdk-ruby/commit/6a484fe05c8d184265a83122ac86b28c35e95e4d))

## 5.21.0 - 2026-11-24

### Fixes

- Middleware: a condition on a list member matches any element ([`a09ac4d`](https://github.com/vpndetection-io/sdk-ruby/commit/a09ac4d65d706bda22a609bdbd6b987c87cacc2a))

## 5.20.1 - 2026-11-24

### Fixes

- Refuse a malformed first or last day on six lookup details ([`3130787`](https://github.com/vpndetection-io/sdk-ruby/commit/31307877fbf1937beeffe6580acba190c9344949))

## 5.20.0 - 2026-11-23

### Features

- Send the user agent of the request you are deciding on with a lookup ([`c7db5a9`](https://github.com/vpndetection-io/sdk-ruby/commit/c7db5a9fe6864a6b9b9a9c4faf74fc6570582526))
- Middleware: allow_bots lets a crawler its operator vouches for through ([`f50944b`](https://github.com/vpndetection-io/sdk-ruby/commit/f50944b3f5c37f98dda836f47ade04dddfec3c3f))

## 5.19.0 - 2026-11-22

### Features

- Read is_bot and bot on every lookup answer ([`3883d1d`](https://github.com/vpndetection-io/sdk-ruby/commit/3883d1d23e18d1624f18de17d1f5005355ec96d6))

### Fixes

- Require the AS's country and RPKI status, as the API always sends them ([`aae4dc1`](https://github.com/vpndetection-io/sdk-ruby/commit/aae4dc1b8f03af630ce7dbbe1669c27effb315c6))

## 5.18.1 - 2026-11-21

### Fixes

- Build a client where a bare Rails constant has no logger ([`2f32663`](https://github.com/vpndetection-io/sdk-ruby/commit/2f32663bda4a2c198f679302c04037eba7a11d08))

## 5.18.0 - 2026-11-20

### Features

- Read the network, service, company and abuse members of an answer ([`6b7f3a5`](https://github.com/vpndetection-io/sdk-ruby/commit/6b7f3a5feec5d6ea3525240f127af32ee452689f))
- Re-pin the spec to 2026.11.20: network, service, company and abuse members ([`138917b`](https://github.com/vpndetection-io/sdk-ruby/commit/138917bd72b55f7d865eab7e8e3115246476fbb1))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`4e86a62`](https://github.com/vpndetection-io/sdk-ruby/commit/4e86a62a50458e55aaebf4b00c396ec6d555bcfe))
- Describe the free trial without a count ([`f3b850b`](https://github.com/vpndetection-io/sdk-ruby/commit/f3b850b30c6cde39c76fd28d034ac20be4dfc17d))

## 5.17.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`db9bf49`](https://github.com/vpndetection-io/sdk-ruby/commit/db9bf49a9ed9c3e64bfef621261f0b500f10c1b6))

## 5.17.0 - 2026-11-18

### Features

- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`c5785d5`](https://github.com/vpndetection-io/sdk-ruby/commit/c5785d5081686a536853b24c4a21c4b7421e4cfc))

## 5.16.0 - 2026-11-16

### Features

- Read the plan's name, and hand back a vocabulary value as served ([`1a6b4a7`](https://github.com/vpndetection-io/sdk-ruby/commit/1a6b4a76a910fe0b61e9a5bd854bf5b968bfa42c))

## 5.15.0 - 2026-11-14

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`2e70f5d`](https://github.com/vpndetection-io/sdk-ruby/commit/2e70f5d987131359d4b7737f98c00eb0737c980b))

## 5.14.2 - 2026-11-13

### Fixes

- End a device poll at its deadline with no request past it ([`1a00833`](https://github.com/vpndetection-io/sdk-ruby/commit/1a00833d2f3aa2665f6ed56cecaa71c8111f8f34))
- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`e92f4e8`](https://github.com/vpndetection-io/sdk-ruby/commit/e92f4e8fa1ce6f10a945c6d14faef76924daea8f))
- Say that a batch request of one address is answered as its lookup ([`e396dc8`](https://github.com/vpndetection-io/sdk-ruby/commit/e396dc8180087b3db85e6e9cea912088fd1ea6ff))

## 5.14.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial and Unlimited, the free plan, and re-pin the spec ([`9d8c0d0`](https://github.com/vpndetection-io/sdk-ruby/commit/9d8c0d0c933d382a84d3c7cc3843d77015b1466f))

## 5.14.0 - 2026-11-11

### Features

- Add trial_expired for a trial key's answers, and re-pin the spec ([`fb94fc0`](https://github.com/vpndetection-io/sdk-ruby/commit/fb94fc005d3d35a553582ac166ae4752d1b0e872))

## 5.13.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`0569a0b`](https://github.com/vpndetection-io/sdk-ruby/commit/0569a0bb2c8c13125ef7c61e1cccec20e2b37a61))

## 5.13.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`fb6654a`](https://github.com/vpndetection-io/sdk-ruby/commit/fb6654a2aceb1f71e60b844004ff06b46e91c663))

## 5.13.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`e1437ab`](https://github.com/vpndetection-io/sdk-ruby/commit/e1437abc527d672038245e930892b595b16aa44e))

## 5.12.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`c780d94`](https://github.com/vpndetection-io/sdk-ruby/commit/c780d94da3c6f6b607c99e43e3f202f37e0df4e3))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`12d4559`](https://github.com/vpndetection-io/sdk-ruby/commit/12d45595c9d6e8d558ce281c10a35939b66b9661))
- Re-pin the spec to 2026.11.03: a proxy flag keeps its last values ([`2e1a26e`](https://github.com/vpndetection-io/sdk-ruby/commit/2e1a26ee648531766640982da609cdf2150a3754))

## 5.11.4 - 2026-11-03

### Fixes

- Refuse a concurrency that is not an Integer from 1, where it is set ([`27155a9`](https://github.com/vpndetection-io/sdk-ruby/commit/27155a9b3e4e7384203d676629d41dc9c782e1f5))

## 5.11.3 - 2026-10-31

### Fixes

- Refuse a retries that is not an Integer from 0, where it is set ([`9237c04`](https://github.com/vpndetection-io/sdk-ruby/commit/9237c046770a68c8b2a04abea5b5399e774f5af6))
- Read a database sample row only as an object ([`60e23a9`](https://github.com/vpndetection-io/sdk-ruby/commit/60e23a93327d6c0440b53e192cfbd90f4470233f))

## 5.11.2 - 2026-10-30

### Fixes

- Read a lowercase t or z in a date-time ([`08ac73d`](https://github.com/vpndetection-io/sdk-ruby/commit/08ac73d5d2475cba851d96e5604a72b3e51d53be))

## 5.11.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`a6a6933`](https://github.com/vpndetection-io/sdk-ruby/commit/a6a69335a8091ce386cf1a5d11961006351f8c36))

## 5.11.0 - 2026-10-22

### Features

- Add oauth.register, for RFC 7591 dynamic client registration ([`49ddcd4`](https://github.com/vpndetection-io/sdk-ruby/commit/49ddcd4923cfda3d7d4fcfe2df147016324dddbf))

### Fixes

- Send a key without the blanks around it, and refuse a control character ([`3411f58`](https://github.com/vpndetection-io/sdk-ruby/commit/3411f588343df3c624cc6d3fc52e5369b4429483))

## 5.10.1 - 2026-10-21

### Fixes

- Read a date only in its RFC 3339 form, on a real day ([`e71071e`](https://github.com/vpndetection-io/sdk-ruby/commit/e71071edddf97bcd879605a6ac0240d56b861b15))

## 5.10.0 - 2026-10-20

### Features

- Re-pin the spec to 2026.10.20: open on databases and downloads ([`fe61573`](https://github.com/vpndetection-io/sdk-ruby/commit/fe615737d18152a3456f4f101518b9a28dd3d430))
- Add location and asn to lookup results, a bogon's included ([`704d53c`](https://github.com/vpndetection-io/sdk-ruby/commit/704d53c101821c624381772887cb81ee5cfd633b))

## 5.9.1 - 2026-10-20

### Fixes

- Refuse a member of the wrong type, or a null the spec does not allow ([`a1fdbc8`](https://github.com/vpndetection-io/sdk-ruby/commit/a1fdbc8d39a9ed8b3b07b9876df1d8bf5a9f2dc3))

## 5.9.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.19: num_ports and num_proxies in the pubproxy detail ([`fa10460`](https://github.com/vpndetection-io/sdk-ruby/commit/fa10460114f48c1e263b7b03df0bd3d78be2c4fa))

### Fixes

- Read a Retry-After date only when it names a real day ([`2c66615`](https://github.com/vpndetection-io/sdk-ruby/commit/2c666151b7d820d9ec86e03dfce385d21f2e9f64))

## 5.8.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: is_pubproxy and the pubproxy detail ([`8e72755`](https://github.com/vpndetection-io/sdk-ruby/commit/8e72755c3d2e168f2a3cd721ec347539afd6bebb))

## 5.7.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`96b4309`](https://github.com/vpndetection-io/sdk-ruby/commit/96b43097f1c85f69d0c048397397bf65ab5a71ab))

### Fixes

- Say the three proxy flags are Scale and above ([`3661797`](https://github.com/vpndetection-io/sdk-ruby/commit/3661797fc09c9b8678727784e966e1354c72fbde))

## 5.6.4 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`e119c00`](https://github.com/vpndetection-io/sdk-ruby/commit/e119c005a5368d1efb71e51bec34db1530d8f7bc))

## 5.6.3 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`5cbbe6e`](https://github.com/vpndetection-io/sdk-ruby/commit/5cbbe6ea1de8007f04944c92d203ea175845a3ad))

## 5.6.2 - 2026-10-08

### Fixes

- Retry a lookup, my_ip, my_entitlement or batch answer a call cannot read ([`043a0e4`](https://github.com/vpndetection-io/sdk-ruby/commit/043a0e4bd2688c06dfd607d0402ad99931291b7e))
- Carry the status when the download link answers 2xx, not its redirect ([`2d191d4`](https://github.com/vpndetection-io/sdk-ruby/commit/2d191d4ea51600ff0893c735491f03be802bcd3b))
- Read a Retry-After as digits or an HTTP date, and nothing else ([`1670ab8`](https://github.com/vpndetection-io/sdk-ruby/commit/1670ab84c3c49370eadafec439a976e2bab6239c))

## 5.6.1 - 2026-10-06

### Fixes

- Raise a 2xx that is not its answer as a retried server_error ([`431e0df`](https://github.com/vpndetection-io/sdk-ruby/commit/431e0df37f9c2b1ab738905fe6406072f73784b1))

## 5.6.0 - 2026-10-05

### Features

- Add the authorization code sign-in, with PKCE ([`669f9a3`](https://github.com/vpndetection-io/sdk-ruby/commit/669f9a3a8cb4f00644816091ac715928d9b1d8e5))

## 5.5.2 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`3abb622`](https://github.com/vpndetection-io/sdk-ruby/commit/3abb622bcf88bfa4f9b4baa2096e0a08a80f958b))

## 5.5.1 - 2026-09-29

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`7b4582d`](https://github.com/vpndetection-io/sdk-ruby/commit/7b4582d520904c38897c401e1bcba73b2817159f))
- Recognize 26 more reserved ranges as bogons, as the API does ([`1cb81f0`](https://github.com/vpndetection-io/sdk-ruby/commit/1cb81f00ecccfd96fb5085b6ab984a2c10db6342))

## 5.5.0 - 2026-09-27

### Features

- Re-pin the spec to 2026.09.26, adding client_id_metadata_document_supported ([`4d89157`](https://github.com/vpndetection-io/sdk-ruby/commit/4d89157da0770f8d1c4cca571c3309e247147e5e))

## 5.4.3 - 2026-09-26

### Fixes

- Share one request per address between concurrent misses ([`b2722c6`](https://github.com/vpndetection-io/sdk-ruby/commit/b2722c6c3cccb5d283295ddac1e22c663375dc72))

## 5.4.2 - 2026-09-24

### Fixes

- Refuse a timeout curl cannot hold, and cap every wait a server sets ([`8788688`](https://github.com/vpndetection-io/sdk-ruby/commit/87886880f25915e410fb16e32c7ee78c49708e2f))
