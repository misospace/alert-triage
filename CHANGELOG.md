# Changelog

## [0.4.0](https://github.com/misospace/alert-triage/compare/v0.3.0...v0.4.0) (2026-12-30)


### Features

* **llm:** emit incident-scoped LiteLLM session ID ([#381](https://github.com/misospace/alert-triage/issues/381)) ([6146839](https://github.com/misospace/alert-triage/commit/6146839827480f4b24724d9fdf525142e5dad410))


### Bug Fixes

* **config:** reject non-positive MAX_ALERTS/FLUSH_DELAY/MAX_WINDOW ([#437](https://github.com/misospace/alert-triage/issues/437)) ([#439](https://github.com/misospace/alert-triage/issues/439)) ([7eb9d63](https://github.com/misospace/alert-triage/commit/7eb9d637708df342f2ef4740aa9d752a6887f2b8))
* **config:** reject non-positive MAX_GROUPS/CORRELATE_SLACK/EVIDENCE_WINDOW/RETENTION/NARRATE_TIMEOUT ([#442](https://github.com/misospace/alert-triage/issues/442)) ([5558148](https://github.com/misospace/alert-triage/commit/5558148999ec479d360d96d2cf7277dc48ae8dc1))
* **container:** update go toolchain (1.27.4 → 1.27.5) ([#412](https://github.com/misospace/alert-triage/issues/412)) ([d8e9cfd](https://github.com/misospace/alert-triage/commit/d8e9cfd4f3948c4bf8a3b359048981efaeedd2b9))
* **deliver:** run the PR write arm off the digest path ([#419](https://github.com/misospace/alert-triage/issues/419)) ([332104c](https://github.com/misospace/alert-triage/commit/332104c021645470f1afbf4606cbde30e28b1124))
* **enrich:** bound per-group pod-log fetches with subjects first ([#426](https://github.com/misospace/alert-triage/issues/426)) ([afbb024](https://github.com/misospace/alert-triage/commit/afbb024ae0302d16fdd9411e0c3e22753ca7e734))
* **enrich:** cut clamp on a UTF-8 rune boundary ([#415](https://github.com/misospace/alert-triage/issues/415)) ([d00028e](https://github.com/misospace/alert-triage/commit/d00028e26efa3c41fb5e10d1391fc693f5ab7c4e)), refs [#400](https://github.com/misospace/alert-triage/issues/400)
* **enrich:** isolate flush-memo hand-outs for pods and nodes ([#429](https://github.com/misospace/alert-triage/issues/429)) ([9f67e17](https://github.com/misospace/alert-triage/commit/9f67e1776bef8ac808d40338ad5d09cf1b097d15))
* **enrich:** keep the newest bytes when a pod-log tail exceeds the cap ([#413](https://github.com/misospace/alert-triage/issues/413)) ([233b73a](https://github.com/misospace/alert-triage/commit/233b73a449c4f9ae1c41d632d8808e585a605053))
* **enrich:** mark pod-log truncation and cut on line or rune boundaries ([#402](https://github.com/misospace/alert-triage/issues/402)) ([e74d874](https://github.com/misospace/alert-triage/commit/e74d874ad5ecfaf923a2b32b465285f2e07adfd6))
* **enrich:** refresh the service-account token after rotation ([#424](https://github.com/misospace/alert-triage/issues/424)) ([87e0a23](https://github.com/misospace/alert-triage/commit/87e0a238d69f566d51af76b82691076989abce89))
* **github-pr:** seed the daily-cap counter from this arm's PRs so restarts do not reset it ([#385](https://github.com/misospace/alert-triage/issues/385)) ([bb216ff](https://github.com/misospace/alert-triage/commit/bb216ff2f37a80d04425ed0ce3bb078c59e53109))
* **github:** drop cap seeds superseded by a newer day's reservation ([#405](https://github.com/misospace/alert-triage/issues/405)) ([8ffdf36](https://github.com/misospace/alert-triage/commit/8ffdf367a1fff69060f44a29e26a3768f588c6fd))
* **github:** flap-control interval gate reads the last comment timestamp ([#399](https://github.com/misospace/alert-triage/issues/399)) ([0bdff8c](https://github.com/misospace/alert-triage/commit/0bdff8c1460f28b05d910d089bdbd0afe39d901f))
* **github:** remember cap-tripped seed scans so groups stop re-paying them ([#404](https://github.com/misospace/alert-triage/issues/404)) ([5b46dfc](https://github.com/misospace/alert-triage/commit/5b46dfcd229e6b9b467284a798ecba5c7a306faa))
* **github:** stop PR-arm scans on non-advancing or page-less rel=next ([#386](https://github.com/misospace/alert-triage/issues/386)) ([#398](https://github.com/misospace/alert-triage/issues/398)) ([f6b0ad2](https://github.com/misospace/alert-triage/commit/f6b0ad28b9b8c8a0f7fef65b8a6d9c903fe06da4))
* **grafana:** bound the incident window by every alert's own timestamps ([#363](https://github.com/misospace/alert-triage/issues/363)) ([#365](https://github.com/misospace/alert-triage/issues/365)) ([f77fd28](https://github.com/misospace/alert-triage/commit/f77fd2864070de269468768bbc926cf78e153796))
* **grafana:** clamp a malformed alert's window so the range never inverts ([#364](https://github.com/misospace/alert-triage/issues/364)) ([#366](https://github.com/misospace/alert-triage/issues/366)) ([fe7156f](https://github.com/misospace/alert-triage/commit/fe7156f0b6cf9956b616bd1d4df98ec9213a09da))
* **history:** newline-terminate the tail before appending ([#425](https://github.com/misospace/alert-triage/issues/425)) ([7c1db07](https://github.com/misospace/alert-triage/commit/7c1db078c7201c7aad1d825570cdb4c39b47249d))
* **ingest:** count only alerts admitted to the window buffer ([#434](https://github.com/misospace/alert-triage/issues/434)) ([6a79c76](https://github.com/misospace/alert-triage/commit/6a79c76d098a38261260f540a9e1aa10a46302ac))
* **logs:** keep the group's log lines when one namespace's reply cannot be read (issue [#348](https://github.com/misospace/alert-triage/issues/348)) ([#360](https://github.com/misospace/alert-triage/issues/360)) ([d855dcb](https://github.com/misospace/alert-triage/commit/d855dcbd37483e1ceee54b0ed3d58f797d15cd02))
* **logs:** state a no-record backend reply as a gap, not an empty scope (issue [#349](https://github.com/misospace/alert-triage/issues/349)) ([#359](https://github.com/misospace/alert-triage/issues/359)) ([c9f4244](https://github.com/misospace/alert-triage/commit/c9f4244772b61e4f1ea288713358dbe1df2fedfa))
* **logs:** state an unqueried scope when a group names no namespace ([#373](https://github.com/misospace/alert-triage/issues/373)) ([#377](https://github.com/misospace/alert-triage/issues/377)) ([29f6a53](https://github.com/misospace/alert-triage/commit/29f6a536f9194f31ad58709e0b37077a9dfb47ad))
* **logs:** surface group namespaces the pod-scoped query never covers (issue [#339](https://github.com/misospace/alert-triage/issues/339)) ([ad44072](https://github.com/misospace/alert-triage/commit/ad4407270564cc8110534dd9d4641f1ca862e066))
* **metrics:** accept rules typed "alerting" so rule expressions resolve ([#353](https://github.com/misospace/alert-triage/issues/353)) ([#355](https://github.com/misospace/alert-triage/issues/355)) ([3cd7cc9](https://github.com/misospace/alert-triage/commit/3cd7cc978461223278b443b922e14cee80c120b8))
* **metrics:** budget each source so one flood cannot evict fixed context or notes ([#344](https://github.com/misospace/alert-triage/issues/344)) ([#350](https://github.com/misospace/alert-triage/issues/350)) ([6382640](https://github.com/misospace/alert-triage/commit/63826403d63d5a9206f19c42a920d20a66dcaff4))
* **metrics:** keep fixed context negatives ahead of rule notes on overflow (issue [#354](https://github.com/misospace/alert-triage/issues/354)) ([#356](https://github.com/misospace/alert-triage/issues/356)) ([eec2614](https://github.com/misospace/alert-triage/commit/eec261410c7e174b881fc1633c38207d9a9615a3))
* **pull:** bound open-PR scan and patch fetch with budgets of their own ([#403](https://github.com/misospace/alert-triage/issues/403)) ([f214739](https://github.com/misospace/alert-triage/commit/f214739dd7baffaea43b27ae9420e3a87d903a16))
* **report:** retry rate-limited Discord digest delivery ([#433](https://github.com/misospace/alert-triage/issues/433)) ([d59db28](https://github.com/misospace/alert-triage/commit/d59db286fe2aec040829f59174b115ef7d1d7e5b))


### Performance Improvements

* **enrich:** read each Flux Kustomization and source once per flush ([#409](https://github.com/misospace/alert-triage/issues/409)) ([3315b3f](https://github.com/misospace/alert-triage/commit/3315b3f473175e57cae70f96f95e11a7b91a003f))
* **enrich:** read each namespace pod list and the node list once per flush ([#378](https://github.com/misospace/alert-triage/issues/378)) ([9e6f39e](https://github.com/misospace/alert-triage/commit/9e6f39e00db8348aaef8d425919de8a8ca261922)), refs [#374](https://github.com/misospace/alert-triage/issues/374)
* **github:** fetch each commit detail once per flush when groups share a revision ([#375](https://github.com/misospace/alert-triage/issues/375)) ([#394](https://github.com/misospace/alert-triage/issues/394)) ([c99116b](https://github.com/misospace/alert-triage/commit/c99116bdd01289d8b64866e312ef733380d78e4a))


### Chores

* adopt AGPL-3.0-only ([#392](https://github.com/misospace/alert-triage/issues/392)) ([e9cdb4e](https://github.com/misospace/alert-triage/commit/e9cdb4e29f166413699ab8e45f9de4b1b782ca0e))
* **ci:** migrate Kanmon to v4 ([#430](https://github.com/misospace/alert-triage/issues/430)) ([f770b79](https://github.com/misospace/alert-triage/commit/f770b790ade5910e53365b942c753fe9cac5292b))
* **container:** update image gcr.io/distroless/static-debian13 (25ac8f0 → aafe993) ([#358](https://github.com/misospace/alert-triage/issues/358)) ([70df6b0](https://github.com/misospace/alert-triage/commit/70df6b0658106947f032be069ce780b3c0b18cf1))
* **container:** update image gcr.io/distroless/static-debian13 (aafe993 → 8ce6dd8) ([#380](https://github.com/misospace/alert-triage/issues/380)) ([e94c062](https://github.com/misospace/alert-triage/commit/e94c0622536d16a85fe61712242b66ecb32cf68a))
* **grafana:** restore comments PR [#365](https://github.com/misospace/alert-triage/issues/365) paraphrased and drop duplicate zero-window test ([#371](https://github.com/misospace/alert-triage/issues/371)) ([bcf4c77](https://github.com/misospace/alert-triage/commit/bcf4c77dc56aea190c451410b50d060702573e99))
* **licensing:** pin corresponding source to released revisions and enforce notice checks ([#414](https://github.com/misospace/alert-triage/issues/414)) ([037bbb0](https://github.com/misospace/alert-triage/commit/037bbb0b0b1033bbf61e060571fd985045fbb2f9))


### Documentation

* add SECURITY.md ([#417](https://github.com/misospace/alert-triage/issues/417)) ([03f7b46](https://github.com/misospace/alert-triage/commit/03f7b46dbb74a6a66ab6f976e9db1d59cce73692))
* require concise source comments ([#391](https://github.com/misospace/alert-triage/issues/391)) ([d93909d](https://github.com/misospace/alert-triage/commit/d93909d68961b49711d0746b5272dd2720511eb1))

## [0.3.0](https://github.com/misospace/alert-triage/compare/v0.2.0...v0.3.0) (2026-11-11)


### Features

* **enrich:** enrich failed Pods with securityContext, PVC mounts, and same-claim siblings ([#140](https://github.com/misospace/alert-triage/issues/140)) ([9f270d7](https://github.com/misospace/alert-triage/commit/9f270d7bd6d4ce47a621ae9eafd65e345fba1067))
* **enrich:** render a refused Flux sourceRef value as an explicit marker ([#318](https://github.com/misospace/alert-triage/issues/318)) ([#321](https://github.com/misospace/alert-triage/issues/321)) ([461ad2d](https://github.com/misospace/alert-triage/commit/461ad2d2d7b62d86f4602cf1d7d2a4e0541c8758))
* **enrich:** render the declared sourceRef group in the Kustomization topology source ([#323](https://github.com/misospace/alert-triage/issues/323)) ([#325](https://github.com/misospace/alert-triage/issues/325)) ([9ea0c80](https://github.com/misospace/alert-triage/commit/9ea0c80d939716a39032d494f4d70a052d03cb52))
* **enrich:** surface Flux Kustomization path, components, and dependsOn for resolved workload ([#153](https://github.com/misospace/alert-triage/issues/153)) ([9d1ca18](https://github.com/misospace/alert-triage/commit/9d1ca18a65306e4288fdf222ef1f64a474582f2c))
* **enrich:** surface ownership chains for resolved jobs and pods ([#131](https://github.com/misospace/alert-triage/issues/131)) ([1dfcff9](https://github.com/misospace/alert-triage/commit/1dfcff98c28712a05f83a9f791c25722c7559e6a))
* **github:** classify reconciled commits against workload paths ([#157](https://github.com/misospace/alert-triage/issues/157)) ([1266b83](https://github.com/misospace/alert-triage/commit/1266b83a25a514091f1411f93d90ef74886d8138))
* **narrate:** support Anthropic messages API ([4e9b0ff](https://github.com/misospace/alert-triage/commit/4e9b0ffbfd894afd1240cf0bf8b7b96072aca21d))
* **narrate:** support Anthropic messages API ([7078989](https://github.com/misospace/alert-triage/commit/70789890a70274a8dbf5ba333b09f5f25e2592ad)), closes [#79](https://github.com/misospace/alert-triage/issues/79)
* **report:** split evidence into direct-subject and context tiers ([be2e13e](https://github.com/misospace/alert-triage/commit/be2e13e0dc2eaecac5c1ca8db70431462e30d14b)), closes [#136](https://github.com/misospace/alert-triage/issues/136)
* **review:** adopt repository skills and v3.6.0 ([#199](https://github.com/misospace/alert-triage/issues/199)) ([609fe78](https://github.com/misospace/alert-triage/commit/609fe7854b6d427d97b470e117fbf9aa1da336e0))


### Bug Fixes

* build LogQL stream selectors for the Loki backend ([#180](https://github.com/misospace/alert-triage/issues/180)) ([e4f046c](https://github.com/misospace/alert-triage/commit/e4f046cda999af578246d903cfd80e4d559b2e12))
* **ci:** keep Go builder patch version aligned ([e517e16](https://github.com/misospace/alert-triage/commit/e517e16b0fed3dffac23f560e7a81d28fb57a166))
* **compact:** exit compact loop on context cancel ([54f9c47](https://github.com/misospace/alert-triage/commit/54f9c47b121a8bbeb817611131da59f81f1018a9))
* **compact:** exit compact loop on context cancel ([2a5bcda](https://github.com/misospace/alert-triage/commit/2a5bcda427e253c039953bc3d73b3a3ca640d015)), closes [#95](https://github.com/misospace/alert-triage/issues/95)
* **container:** update go toolchain ([5468bca](https://github.com/misospace/alert-triage/commit/5468bcac309b796979d86925396892a514828eca))
* **container:** update go toolchain ([0d423dc](https://github.com/misospace/alert-triage/commit/0d423dc53ca799dadd8da299c4e75151c3d13fab))
* **container:** update go toolchain (1.27.2 → 1.27.3) ([#232](https://github.com/misospace/alert-triage/issues/232)) ([c3f0fc2](https://github.com/misospace/alert-triage/commit/c3f0fc2b4c75bb67036be0aa97f757eadf647019))
* **container:** update go toolchain (1.27.3 → 1.27.4) ([2dd7a65](https://github.com/misospace/alert-triage/commit/2dd7a6510e0bd84b87a52b06ace2a6467e295991))
* **correlate:** derive group node independent of member order ([#298](https://github.com/misospace/alert-triage/issues/298)) ([#304](https://github.com/misospace/alert-triage/issues/304)) ([afde1cd](https://github.com/misospace/alert-triage/commit/afde1cd796b1c4f625a66411ba198ddcb642ed99))
* **correlate:** keep sender fingerprints out of the labels-hash key space ([#303](https://github.com/misospace/alert-triage/issues/303)) ([e299b88](https://github.com/misospace/alert-triage/commit/e299b8869396cfcc63700e17b34c38282f6c7f8c))
* **correlate:** key node attribution by alert identity ([#299](https://github.com/misospace/alert-triage/issues/299)) ([c5b8c98](https://github.com/misospace/alert-triage/commit/c5b8c98d142a2cc64601c373b15b2e686dbf9bbb))
* **deliver:** thread caller context into GitHub issue and PR write arms ([3a4218a](https://github.com/misospace/alert-triage/commit/3a4218a1f1b49cc4d087b447703ab0845b9737df))
* **deliver:** thread caller context through Deliver so the Discord POST honours the SIGTERM drain ([a9714d9](https://github.com/misospace/alert-triage/commit/a9714d9cb299faf18d79b059d808115459b71fd8))
* **deliver:** thread caller context through Deliver so the Discord POST honours the SIGTERM drain ([30093de](https://github.com/misospace/alert-triage/commit/30093de5484fddf09ebad34e22870db75df641d2)), closes [#104](https://github.com/misospace/alert-triage/issues/104)
* **deps:** update go module directive (1.27.1 → 1.27.2) ([#188](https://github.com/misospace/alert-triage/issues/188)) ([a020094](https://github.com/misospace/alert-triage/commit/a020094a76c16d27534d8089a55e2cd8634c9c47))
* **enrich:** address review findings on bounded fetchPodLogs concurrency ([4f6be22](https://github.com/misospace/alert-triage/commit/4f6be229d4efe188410a4f5a27633f34faaa93d1)), closes [#146](https://github.com/misospace/alert-triage/issues/146)
* **enrich:** capture terminated container status and fetch the correct log stream for failed Pods ([#149](https://github.com/misospace/alert-triage/issues/149)) ([62dab29](https://github.com/misospace/alert-triage/commit/62dab2938154921299a2b47c6b5e0ed1a96bf67a)), closes [#128](https://github.com/misospace/alert-triage/issues/128)
* **enrich:** gate the subject-events and ownership-chains negatives on a successful read ([#333](https://github.com/misospace/alert-triage/issues/333)) ([#336](https://github.com/misospace/alert-triage/issues/336)) ([0993111](https://github.com/misospace/alert-triage/commit/0993111e5b77a5352c2cbd23ca1ae35f8a7cf10b))
* **enrich:** honor the namespace of Flux source references ([#305](https://github.com/misospace/alert-triage/issues/305)) ([c88fd8f](https://github.com/misospace/alert-triage/commit/c88fd8f1a2fda25c9e450cff09d2af449d33feaa))
* **enrich:** initialise logsBackend HTTP client in newLogsBackend ([e145796](https://github.com/misospace/alert-triage/commit/e1457961f405b02a88b98f5025c9bf774e3688d8))
* **enrich:** initialise logsBackend HTTP client in newLogsBackend ([116fe2a](https://github.com/misospace/alert-triage/commit/116fe2a9d3452485daeb7776ab48125c6fd70924)), closes [#82](https://github.com/misospace/alert-triage/issues/82)
* **enrich:** judge the strict basic-scheme form before the greedy word group swallows the credential ([#229](https://github.com/misospace/alert-triage/issues/229)) ([ce2bdd8](https://github.com/misospace/alert-triage/commit/ce2bdd8dc79159eaeefb69612368caad81c76a82))
* **enrich:** keep glued scheme word when redacting a gate-passing run ([#244](https://github.com/misospace/alert-triage/issues/244)) ([0612a69](https://github.com/misospace/alert-triage/commit/0612a699211838ee533a8e8af9f4e1653574f75d))
* **enrich:** propagate context.Context through kube.get and enrich helpers ([955a5ff](https://github.com/misospace/alert-triage/commit/955a5ffaa9f33cfdb956c80a2c956a6b09665892))
* **enrich:** propagate context.Context through kube.get and enrich helpers ([7af7f55](https://github.com/misospace/alert-triage/commit/7af7f55127568737428d152066821be43952ec00)), closes [#91](https://github.com/misospace/alert-triage/issues/91)
* **enrich:** read Flux sources in the group the sourceRef names ([#324](https://github.com/misospace/alert-triage/issues/324)) ([4f1d705](https://github.com/misospace/alert-triage/commit/4f1d70570860e27c6c186faaa58369d68d33f95b))
* **enrich:** rebase declined-tail sanitization after merged [#239](https://github.com/misospace/alert-triage/issues/239) ([#245](https://github.com/misospace/alert-triage/issues/245)) ([43bbede](https://github.com/misospace/alert-triage/commit/43bbede9b0f094a55bc0943b1cab1345f9f110c4))
* **enrich:** rebase join-segment redaction onto merged [#237](https://github.com/misospace/alert-triage/issues/237) ([#239](https://github.com/misospace/alert-triage/issues/239)) ([cca9f93](https://github.com/misospace/alert-triage/commit/cca9f938d522c666c7373034da82738614a956b2))
* **enrich:** redact a basic-auth credential glued to a token by "=" ([#237](https://github.com/misospace/alert-triage/issues/237)) ([6f2d6e7](https://github.com/misospace/alert-triage/commit/6f2d6e7aa97eba39119376460ef8f4c904618091))
* **enrich:** redact basic-auth credential in front of prose the decode gate cannot separate ([#263](https://github.com/misospace/alert-triage/issues/263)) ([#266](https://github.com/misospace/alert-triage/issues/266)) ([608a4c5](https://github.com/misospace/alert-triage/commit/608a4c51aa2085baf952f2e9fdec4b5b2cba0564))
* **enrich:** redact basic-auth credentials behind a mid-run scheme word ([#262](https://github.com/misospace/alert-triage/issues/262)) ([#283](https://github.com/misospace/alert-triage/issues/283)) ([d19b320](https://github.com/misospace/alert-triage/commit/d19b32083249129c2f3c81a3b5b2d09507cb0582))
* **enrich:** redact basic-auth credentials behind percent-encoded glue ([#225](https://github.com/misospace/alert-triage/issues/225)) ([913c4f4](https://github.com/misospace/alert-triage/commit/913c4f4f83991941c6fb984760b2f966d608b7e6))
* **enrich:** redact basic-auth credentials glued to scheme words by "+"/"/" and around mid-run scheme words ([#243](https://github.com/misospace/alert-triage/issues/243)) ([aba8f8b](https://github.com/misospace/alert-triage/commit/aba8f8bcc14fe0e0e5afbdd40adace7a68ea2720))
* **enrich:** redact basic-auth credentials glued to the scheme by percent-encoded separators ([#222](https://github.com/misospace/alert-triage/issues/222)) ([4430e3f](https://github.com/misospace/alert-triage/commit/4430e3fc93ed3bfb0cd8e20529e8a01eb74c040e))
* **enrich:** redact basic-auth payloads the glue and prose hide from the decode gate ([#264](https://github.com/misospace/alert-triage/issues/264)) ([0b993da](https://github.com/misospace/alert-triage/commit/0b993da28e413da85d97081cf7b5769f7dc12da1))
* **enrich:** redact Bearer headers and JSON-quoted secrets from pod logs ([#207](https://github.com/misospace/alert-triage/issues/207)) ([68ebcad](https://github.com/misospace/alert-triage/commit/68ebcadbba9071bb9c4eea9987654b4fc3938868))
* **enrich:** redact credential behind "=" join in declined header value ([#252](https://github.com/misospace/alert-triage/issues/252)) ([529608b](https://github.com/misospace/alert-triage/commit/529608be28853ea782542afe560efe85d0a03e32))
* **enrich:** redact credential glued to a following scheme word ([#227](https://github.com/misospace/alert-triage/issues/227)) ([#241](https://github.com/misospace/alert-triage/issues/241)) ([76255eb](https://github.com/misospace/alert-triage/commit/76255ebfcd70ca9718c575fe9a8b6c8626f1dba4))
* **enrich:** redact credential material carried in a basic-auth tail ([#217](https://github.com/misospace/alert-triage/issues/217)) ([#228](https://github.com/misospace/alert-triage/issues/228)) ([e767f7a](https://github.com/misospace/alert-triage/commit/e767f7adff90f8d4b26254a02e0469e46208ce00))
* **enrich:** redact credentials in gate-failing "=" join segments of declined header values ([#261](https://github.com/misospace/alert-triage/issues/261)) ([cb67dbe](https://github.com/misospace/alert-triage/commit/cb67dbe27fbec97d074afbc5d1eefe28d0bdc02d))
* **enrich:** redact dotted-JWT and percent-encoded remnants after basic-auth tokens ([#216](https://github.com/misospace/alert-triage/issues/216)) ([6f53ab2](https://github.com/misospace/alert-triage/commit/6f53ab2cb1cd4074beb0a1903b11cbe036cde66c))
* **enrich:** redact HTTP basic-auth credentials from pod logs ([#212](https://github.com/misospace/alert-triage/issues/212)) ([0d21ba8](https://github.com/misospace/alert-triage/commit/0d21ba85ceabad7bce0b4c813b04a513e3278ed0)), closes [#208](https://github.com/misospace/alert-triage/issues/208)
* **enrich:** refuse sourceRef kind that is not one path segment ([#330](https://github.com/misospace/alert-triage/issues/330)) ([0951df1](https://github.com/misospace/alert-triage/commit/0951df1b67fdf12359670aff30b8493ef3aeda8e))
* **enrich:** refuse the Kustomization source fragment on an unsafe sourceRef kind ([#326](https://github.com/misospace/alert-triage/issues/326)) ([#328](https://github.com/misospace/alert-triage/issues/328)) ([fb5d912](https://github.com/misospace/alert-triage/commit/fb5d912aa44ecef66c448c046731e8919ac05659))
* **enrich:** remove dead fluxHelmPath rescue branch ([627e7f5](https://github.com/misospace/alert-triage/commit/627e7f5e7b6b575defaa451318c7bb6144567174))
* **enrich:** remove dead fluxHelmPath rescue branch ([9764840](https://github.com/misospace/alert-triage/commit/976484092a41f0faba825fe10765c10a3eb77ce4)), closes [#92](https://github.com/misospace/alert-triage/issues/92)
* **enrich:** scope events to resolved subjects ([#142](https://github.com/misospace/alert-triage/issues/142)) ([61ac1b7](https://github.com/misospace/alert-triage/commit/61ac1b71a211d71cf6ccc51b380dd2fdfddd28f4))
* **enrich:** scope the direct evidence tier to resolved subjects ([15f81e3](https://github.com/misospace/alert-triage/commit/15f81e3750566b0ddc0a11e7b58219a420d4c65b)), closes [#136](https://github.com/misospace/alert-triage/issues/136)
* **enrich:** treat failed Flux list reads as unavailable, not quiet ([#302](https://github.com/misospace/alert-triage/issues/302)) ([21229ac](https://github.com/misospace/alert-triage/commit/21229acdbbdcb4313d1ec85dbe0f4d629e8f7e15))
* **enrich:** treat failed node reads as unavailable, not healthy ([#301](https://github.com/misospace/alert-triage/issues/301)) ([8aa556d](https://github.com/misospace/alert-triage/commit/8aa556ddccd874481e609468c27f547f078f43b0)), closes [#294](https://github.com/misospace/alert-triage/issues/294)
* **enrich:** validate the alert namespace as one path segment ([#311](https://github.com/misospace/alert-triage/issues/311)) ([#332](https://github.com/misospace/alert-triage/issues/332)) ([a9b835b](https://github.com/misospace/alert-triage/commit/a9b835b995c7cea032817a7fa657fdea921629b0))
* **enrich:** validate the Argo Application instance and the Flux list namespace ([#308](https://github.com/misospace/alert-triage/issues/308)) ([#310](https://github.com/misospace/alert-triage/issues/310)) ([0e9194d](https://github.com/misospace/alert-triage/commit/0e9194d7f6eec221c5f5fe374af299b24778fefa))
* **enrich:** validate the Kustomization namespace and name from the pod annotations ([#306](https://github.com/misospace/alert-triage/issues/306)) ([#309](https://github.com/misospace/alert-triage/issues/309)) ([b1f0bd8](https://github.com/misospace/alert-triage/commit/b1f0bd80c81eb009d1f6870e0fad1a247f97f0cb))
* **flux:** treat healthy Flux reconciles as neutral, not a deploy ([30aa330](https://github.com/misospace/alert-triage/commit/30aa33059d6e974e9ea00fcea1740186495da18a))
* **flux:** treat healthy Flux reconciles as neutral, not a deploy ([db53d20](https://github.com/misospace/alert-triage/commit/db53d20aae0850aa4b03cd6858f9a6eca0a80aa1)), closes [#133](https://github.com/misospace/alert-triage/issues/133)
* **github,report:** redact credentials from alert metadata before durable surfaces ([#277](https://github.com/misospace/alert-triage/issues/277)) ([9e02f5f](https://github.com/misospace/alert-triage/commit/9e02f5f12435b144469d4ee35d0f3da0011853e7))
* **github:** exclude pull requests from incident issue deduplication ([#279](https://github.com/misospace/alert-triage/issues/279)) ([ecf4361](https://github.com/misospace/alert-triage/commit/ecf4361d07da643691050173cd41941b9b3bcc1a))
* **github:** sync severity label after a re-fire comment ([#173](https://github.com/misospace/alert-triage/issues/173)) ([b5d1f9f](https://github.com/misospace/alert-triage/commit/b5d1f9f9ed2bf76eaddd514cb4b4c8421774452b)), closes [#171](https://github.com/misospace/alert-triage/issues/171)
* **grafana:** escape namespace in Explore LogQL selector ([#193](https://github.com/misospace/alert-triage/issues/193)) ([bd51634](https://github.com/misospace/alert-triage/commit/bd516345160974790fc5f5e59b8488876b820606))
* **grafana:** suppress Explore links when the group has no usable window ([adfa5a6](https://github.com/misospace/alert-triage/commit/adfa5a6669d00f18b6a60a7e219d564581f4a4e3))
* **grafana:** suppress Explore links when the group has no usable window ([6aa134b](https://github.com/misospace/alert-triage/commit/6aa134bd4d48260c6b0c29460226d5fa76cb6c4a)), closes [#106](https://github.com/misospace/alert-triage/issues/106)
* **history:** only record sightings after Deliver succeeds ([ba25adc](https://github.com/misospace/alert-triage/commit/ba25adc5ed28e1cce3091f5003cba394051d8922))
* **history:** only record sightings after Deliver succeeds ([70b85a7](https://github.com/misospace/alert-triage/commit/70b85a7d3565557bef529ed5e7cbb1c187df179b)), closes [#102](https://github.com/misospace/alert-triage/issues/102)
* **history:** re-append records stranded by Compact's rename ([#174](https://github.com/misospace/alert-triage/issues/174)) ([efdfb4a](https://github.com/misospace/alert-triage/commit/efdfb4a04405a9a098df7107c060baf84600ff29))
* **history:** release h.mu around the Compact rewrite so PriorSeen/Record do not stall on a slow rename ([be6c37f](https://github.com/misospace/alert-triage/commit/be6c37f3dbd8e32728094313e2aa4e6f65dfd805))
* **history:** release h.mu around the Compact rewrite so PriorSeen/Record do not stall on a slow rename ([aa81f18](https://github.com/misospace/alert-triage/commit/aa81f18a52aeffa1111a27d4f478924954f0fa32)), closes [#147](https://github.com/misospace/alert-triage/issues/147)
* **history:** survive an oversized JSONL line in History.load ([#165](https://github.com/misospace/alert-triage/issues/165)) ([2fdb482](https://github.com/misospace/alert-triage/commit/2fdb48267839ba7e5a02887920dad335f8df7964))
* include rename source paths in commit relevance checks ([#194](https://github.com/misospace/alert-triage/issues/194)) ([034c786](https://github.com/misospace/alert-triage/commit/034c7861d6eb5cb50e13b2d1560ae7722fe5c48b))
* **logs:** scope backend logs to resolved alert subjects ([404d973](https://github.com/misospace/alert-triage/commit/404d973ee69483e57a01a39730ae2f35a92c7cb6))
* **logs:** scope backend logs to resolved alert subjects ([8977e0d](https://github.com/misospace/alert-triage/commit/8977e0dc9c7a4fbe2401dc1e1645837265c894e9)), closes [#129](https://github.com/misospace/alert-triage/issues/129)
* **logs:** skip unreadable VictoriaLogs lines instead of failing the whole read ([#346](https://github.com/misospace/alert-triage/issues/346)) ([a2bcc1c](https://github.com/misospace/alert-triage/commit/a2bcc1c68f16e7013204684182d15e7fad60a1e8))
* **metrics:** cap subject and context metric series before render ([#341](https://github.com/misospace/alert-triage/issues/341)) ([#345](https://github.com/misospace/alert-triage/issues/345)) ([4011c20](https://github.com/misospace/alert-triage/commit/4011c205257bcdea6fc41ed6e2002bf4dfeec77e))
* **metrics:** escape backslashes in label values for PromQL ([#164](https://github.com/misospace/alert-triage/issues/164)) ([e3da929](https://github.com/misospace/alert-triage/commit/e3da92990a582a57896b5a55634be3370047d9f2)), closes [#161](https://github.com/misospace/alert-triage/issues/161)
* **metrics:** escape newlines and carriage returns in label values ([#247](https://github.com/misospace/alert-triage/issues/247)) ([0c3edb0](https://github.com/misospace/alert-triage/commit/0c3edb0c688a22dee5860c81287f97415f83fe5b))
* **metrics:** fire narration-failure counter on empty or unparseable replies ([37ec472](https://github.com/misospace/alert-triage/commit/37ec4729c859626a54d010ad17c563ed966f9012))
* **metrics:** fire narration-failure counter on empty or unparseable replies ([ade7cc9](https://github.com/misospace/alert-triage/commit/ade7cc931e013bd29b165782bf4e51a1cb9fdf49)), closes [#99](https://github.com/misospace/alert-triage/issues/99)
* **metrics:** match memory utilization by container identity ([#197](https://github.com/misospace/alert-triage/issues/197)) ([1e28093](https://github.com/misospace/alert-triage/commit/1e28093225625e904ce90bdb833717e797dacbb2))
* **metrics:** scope direct metric evidence per source ([e47f8aa](https://github.com/misospace/alert-triage/commit/e47f8aaa17a66bbdbf50bcc7282712d2efbdc3b8)), closes [#136](https://github.com/misospace/alert-triage/issues/136)
* **narrate:** align anthropicReq struct fields and add reasoning-model fallback ([7515231](https://github.com/misospace/alert-triage/commit/75152313de7080759852b76179aed8f442676383))
* **net:** cap success-path HTTP response reads with over-cap detection ([#220](https://github.com/misospace/alert-triage/issues/220)) ([207283a](https://github.com/misospace/alert-triage/commit/207283a7f1714372cfb6044e77ba381b3428d87c))
* **propose:** carry original trailing newlines through applyDiff ([#281](https://github.com/misospace/alert-triage/issues/281)) ([#289](https://github.com/misospace/alert-triage/issues/289)) ([41f19d6](https://github.com/misospace/alert-triage/commit/41f19d6fb6c5cd67999d50c8628be13febd1d830))
* **propose:** decode decimal P and E quantity suffixes ([#254](https://github.com/misospace/alert-triage/issues/254)) ([a9c0ae9](https://github.com/misospace/alert-triage/commit/a9c0ae955186adfc55ed152c8bb119c9edd22528))
* **propose:** gate unified-diff proposals on memory-pressure alerts ([#163](https://github.com/misospace/alert-triage/issues/163)) ([9f7c90b](https://github.com/misospace/alert-triage/commit/9f7c90bc8396dde85a36ed96ce006d736f77d424)), closes [#160](https://github.com/misospace/alert-triage/issues/160)
* **propose:** rewrite the memory scalar in place so foreign formatting cannot drop the change ([#282](https://github.com/misospace/alert-triage/issues/282)) ([7f66e44](https://github.com/misospace/alert-triage/commit/7f66e44a188c7a0e4327fda2b8c078dcfe401923))
* **propose:** skip memory bumps that overflow to +Inf ([#255](https://github.com/misospace/alert-triage/issues/255)) ([#257](https://github.com/misospace/alert-triage/issues/257)) ([5f248c5](https://github.com/misospace/alert-triage/commit/5f248c5335b4623c190bf60b2e2223ac3b59d9d9))
* redact credential-bearing label values in chat, titles and links ([#278](https://github.com/misospace/alert-triage/issues/278)) ([#290](https://github.com/misospace/alert-triage/issues/290)) ([fc0391d](https://github.com/misospace/alert-triage/commit/fc0391d8dc67a35ce3566a6a676eda791d91560d))
* **redact:** lose credentials behind a non-decoding head and behind a glued scheme word ([#337](https://github.com/misospace/alert-triage/issues/337)) ([0f54847](https://github.com/misospace/alert-triage/commit/0f54847e94b0f860ae9da52622e61c64a3829fe9))
* **report:** break every dash run of three or more as a fixed point ([#317](https://github.com/misospace/alert-triage/issues/317)) ([631c41f](https://github.com/misospace/alert-triage/commit/631c41f717c8f6d89420449e9187bf0e50be6c68)), closes [#313](https://github.com/misospace/alert-triage/issues/313)
* **report:** cap model reply body before decoding ([#209](https://github.com/misospace/alert-triage/issues/209)) ([3ec3104](https://github.com/misospace/alert-triage/commit/3ec31042cde422c020d356282e1d7c900bcfbd43))
* **report:** carry the "Tracked:" issue link into the Discord digest body ([#172](https://github.com/misospace/alert-triage/issues/172)) ([39c5624](https://github.com/misospace/alert-triage/commit/39c562408d89896237dbfa0ba0960c1d6b991050)), closes [#168](https://github.com/misospace/alert-triage/issues/168)
* **report:** close code fence left open by description truncation ([#288](https://github.com/misospace/alert-triage/issues/288)) ([cce18ab](https://github.com/misospace/alert-triage/commit/cce18ab28227e60e6a1518266094b8a381181dfa)), closes [#275](https://github.com/misospace/alert-triage/issues/275)
* **report:** enforce complete Discord embed budgets before delivery ([#276](https://github.com/misospace/alert-triage/issues/276)) ([369f891](https://github.com/misospace/alert-triage/commit/369f891c024d38701ac3b818d05eee9c60eb2dc0))
* **report:** propagate caller context into Narrate's model call ([8f3dcfb](https://github.com/misospace/alert-triage/commit/8f3dcfbb52c1ee6590dcf6e33d6616a7945ef2ab))
* **report:** propagate caller context into Narrate's model call ([d5dbb80](https://github.com/misospace/alert-triage/commit/d5dbb808a0e11e06b33968760df362c5ecefb2d9)), closes [#101](https://github.com/misospace/alert-triage/issues/101)
* **report:** sanitise pod logs to prevent Discord fence breakout ([e921eea](https://github.com/misospace/alert-triage/commit/e921eeada25334593d1ebdb925bd0fe55677a4e9))
* **report:** sanitise pod logs to prevent Discord fence breakout ([5263d01](https://github.com/misospace/alert-triage/commit/5263d0195345979233ebcabbdaea18b50064eae5)), closes [#103](https://github.com/misospace/alert-triage/issues/103)
* **report:** sanitize backend log lines against Discord fence breakout ([#291](https://github.com/misospace/alert-triage/issues/291)) ([3c2f5ab](https://github.com/misospace/alert-triage/commit/3c2f5ab803e7bf0d7bcb15ff725e1c4906c5738c))
* **report:** stop scoping no-subject negatives to an unseen subject ([aa0d5a6](https://github.com/misospace/alert-triage/commit/aa0d5a69969c16b1d2e58f6a2f24e8107959dac7)), closes [#136](https://github.com/misospace/alert-triage/issues/136)
* **report:** tier direct-subject evidence above contextual evidence ([367c51d](https://github.com/misospace/alert-triage/commit/367c51d39139a11626613ed530dfdc7509f8fc50))
* **review:** enable specialist Anthropic effort support ([#233](https://github.com/misospace/alert-triage/issues/233)) ([13d3cf2](https://github.com/misospace/alert-triage/commit/13d3cf201343b9e6d631c0299c13be93c15adaca))
* **server:** set ReadTimeout, WriteTimeout, IdleTimeout on http.Server ([#256](https://github.com/misospace/alert-triage/issues/256)) ([fe60453](https://github.com/misospace/alert-triage/commit/fe604538734925f739c28c55346038bbaec57a36))
* **shutdown:** pass cancellable context to flush loop and Narrate ([11bcd58](https://github.com/misospace/alert-triage/commit/11bcd5805c95d52cbec8cf3a5931e1c0df5a412f))
* **shutdown:** pass cancellable context to flush loop and Narrate ([9cfb5a7](https://github.com/misospace/alert-triage/commit/9cfb5a728b33c4457dbe069846caad40545bf67c)), closes [#100](https://github.com/misospace/alert-triage/issues/100)


### Performance Improvements

* **enrich:** bound per-pod log fetch concurrency in fetchPodLogs ([9fa2c7f](https://github.com/misospace/alert-triage/commit/9fa2c7f8791572e2f68e08734d2d426175f479d8))
* **enrich:** bound per-pod log fetch concurrency in fetchPodLogs ([a8755dd](https://github.com/misospace/alert-triage/commit/a8755ddd94c5d4db75f16ce9a6e56e6011597176)), closes [#146](https://github.com/misospace/alert-triage/issues/146)
* **metrics:** fetch /api/v1/rules once per flush and share across groups ([3d3d103](https://github.com/misospace/alert-triage/commit/3d3d1034ce0833d1b45d4621e3a2635b47d3be45))
* **metrics:** fetch /api/v1/rules once per flush and share across groups ([b310d49](https://github.com/misospace/alert-triage/commit/b310d497bb97f5945e629e4afc9d4b4bfd25da7e)), closes [#66](https://github.com/misospace/alert-triage/issues/66)


### Chores

* **ai-review:** upgrade reviewer to v3.2.0 ([#182](https://github.com/misospace/alert-triage/issues/182)) ([2ff488f](https://github.com/misospace/alert-triage/commit/2ff488fb71fdb219364bb6fe1952a895d0abbc51))
* **ci:** disable experimental requirement tracing ([#198](https://github.com/misospace/alert-triage/issues/198)) ([d6c3067](https://github.com/misospace/alert-triage/commit/d6c3067e64a86cc9bbb1685fd68370dd49db80c7))
* **container:** update image docker.io/library/golang (4cb7ac9 → 8a5910f) ([#169](https://github.com/misospace/alert-triage/issues/169)) ([8c9f709](https://github.com/misospace/alert-triage/commit/8c9f70999972a3b88a1beb70129aa3ce17e3a537))
* **container:** update image docker.io/library/golang (cf6fca6 → 4cb7ac9) ([#167](https://github.com/misospace/alert-triage/issues/167)) ([dc43526](https://github.com/misospace/alert-triage/commit/dc43526b45a05368858418483fe34ffdab87bc02))
* **container:** update image gcr.io/distroless/static-debian13 (18f4cc2 → 25ac8f0) ([#292](https://github.com/misospace/alert-triage/issues/292)) ([7502dfc](https://github.com/misospace/alert-triage/commit/7502dfc7872ecff5050da3877617405f66dd09ce))
* **container:** update image gcr.io/distroless/static-debian13 (1c2c046 → e2e927e) ([1d6f60b](https://github.com/misospace/alert-triage/commit/1d6f60bd1bfe43b1c89ada5bba3144eb906c8892))
* **container:** update image gcr.io/distroless/static-debian13 (1c2c046 → e2e927e) ([26a2295](https://github.com/misospace/alert-triage/commit/26a22950b20d2efc74d6c43cbec09ec46256c0d3))
* **container:** update image gcr.io/distroless/static-debian13 (5167571 → d620678) ([#219](https://github.com/misospace/alert-triage/issues/219)) ([4b1bd6e](https://github.com/misospace/alert-triage/commit/4b1bd6e9aa21b821f17612f6a7a139aaee744067))
* **container:** update image gcr.io/distroless/static-debian13 (d620678 → 18f4cc2) ([#258](https://github.com/misospace/alert-triage/issues/258)) ([2d62caf](https://github.com/misospace/alert-triage/commit/2d62caf9ca70c5c800a19028efde29bdbfc9e4a1))
* **container:** update image gcr.io/distroless/static-debian13 (e2e927e → 5167571) ([#206](https://github.com/misospace/alert-triage/issues/206)) ([99290f8](https://github.com/misospace/alert-triage/commit/99290f86116be95a14a22bbf5bb18d32bd927147))
* **correlate:** remove dead itoa helper, use strconv.Itoa ([#189](https://github.com/misospace/alert-triage/issues/189)) ([73625c4](https://github.com/misospace/alert-triage/commit/73625c4dd56c7ed340d59010f35162f286d1b647)), closes [#93](https://github.com/misospace/alert-triage/issues/93)
* **deps:** add gopkg.in/check.v1 to go.sum for a complete module graph ([914f344](https://github.com/misospace/alert-triage/commit/914f344ce2d0de8c4f8c2087b873f1965c3226ed))
* **deps:** add gopkg.in/check.v1 to go.sum for a complete module graph ([c058467](https://github.com/misospace/alert-triage/commit/c058467149156999afb879de9fb9b24089fb75ff)), closes [#105](https://github.com/misospace/alert-triage/issues/105)
* **enrich:** resolve KubeJobFailed job_name alerts to the Job and its owned Pods ([f573ddf](https://github.com/misospace/alert-triage/commit/f573ddf1edee0afb793f5cbe31cea4fb43e0f7f6))
* **enrich:** resolve KubeJobFailed job_name alerts to the Job and its owned Pods ([833c5ed](https://github.com/misospace/alert-triage/commit/833c5ede6df8d4ca640e4a3cf79569efb5a5ad94)), closes [#127](https://github.com/misospace/alert-triage/issues/127)
* **enrich:** surface Job/Pod ownerReferences and controller identity in ownership chains ([4ac1d55](https://github.com/misospace/alert-triage/commit/4ac1d557c0f669bd74bcc3bff5f6ec2a8d809ec2))
* update native loop settings ([8fcc456](https://github.com/misospace/alert-triage/commit/8fcc45603441676fbf76f47d2620f6072d66b979))
* update native loop settings ([927d949](https://github.com/misospace/alert-triage/commit/927d9499d658458113836b0657d285c91361acdb))


### Documentation

* **metrics:** correct metricsHandler comment to reflect requireAuth wrapping ([e0b89c4](https://github.com/misospace/alert-triage/commit/e0b89c40287c077cbfce587a9497bfb0a835143d))
* **metrics:** correct metricsHandler comment to reflect requireAuth wrapping ([93eed29](https://github.com/misospace/alert-triage/commit/93eed290c0e884e88b36afafb89178e7e06f6918)), closes [#84](https://github.com/misospace/alert-triage/issues/84)
* **rbac:** document every read-only Kubernetes resource enrichment uses ([#192](https://github.com/misospace/alert-triage/issues/192)) ([04aafc5](https://github.com/misospace/alert-triage/commit/04aafc5a063b90c6227a4c4d9667e262e16902be)), closes [#183](https://github.com/misospace/alert-triage/issues/183)


### Refactors

* **enrich:** extract pod-log collection into enrich_podlogs.go ([#251](https://github.com/misospace/alert-triage/issues/251)) ([#286](https://github.com/misospace/alert-triage/issues/286)) ([872e1e4](https://github.com/misospace/alert-triage/commit/872e1e4a9c5e6ec774720a72bf3d7caf8f793675))
* **enrich:** move credential redaction into enrich_redact.go ([#284](https://github.com/misospace/alert-triage/issues/284)) ([bdc74d4](https://github.com/misospace/alert-triage/commit/bdc74d4b95f263c63f2098d614dbe588252169c6))
* **enrich:** move Flux/GitOps lookups into enrich_flux.go ([#285](https://github.com/misospace/alert-triage/issues/285)) ([9eaffa5](https://github.com/misospace/alert-triage/commit/9eaffa54db3443e02230cbfe96074878b3f9ce3f)), closes [#250](https://github.com/misospace/alert-triage/issues/250)
* **github:** drop dead CommentList field from ghIssue ([1deb222](https://github.com/misospace/alert-triage/commit/1deb222633fd1695f061028ae0450f9344457f01))
* **github:** drop dead CommentList field from ghIssue ([332e633](https://github.com/misospace/alert-triage/commit/332e63315e38ada8267b0b40330fbd8541c0c9ca)), closes [#98](https://github.com/misospace/alert-triage/issues/98)
* **grafana:** inline osGetenv indirection in envGrafanaURL ([56515ad](https://github.com/misospace/alert-triage/commit/56515ad8e8d4d46fc3b2c55ff0907df80fdb487e))
* **grafana:** inline osGetenv indirection in envGrafanaURL ([3b66bbf](https://github.com/misospace/alert-triage/commit/3b66bbf3f8a5ff1fbb7fd16f4b7286ee151626ec)), closes [#94](https://github.com/misospace/alert-triage/issues/94)
* **metrics:** remove dead EnrichMetrics method and its tests ([2120dec](https://github.com/misospace/alert-triage/commit/2120dec34eb158ba947cac23906092f290ad5683))
* **metrics:** remove dead EnrichMetrics method and its tests ([13f0f87](https://github.com/misospace/alert-triage/commit/13f0f87ec4dcbd419ca836ba275130c979796cea)), closes [#121](https://github.com/misospace/alert-triage/issues/121)

## [0.2.0](https://github.com/misospace/alert-triage/compare/v0.1.9...v0.2.0) (2026-08-22)


### Features

* **enrich:** resolve GitOps repo path for alerted workloads ([9890957](https://github.com/misospace/alert-triage/commit/989095719d70d6f0be7aeee8bc6c53624a9c6d54))
* **enrich:** resolve GitOps repo path for alerted workloads ([81ca495](https://github.com/misospace/alert-triage/commit/81ca495e2c292c76ea9153bfc1152433ce071ba1)), closes [#34](https://github.com/misospace/alert-triage/issues/34)
* **github:** open PRs for fix proposals ([81b2fee](https://github.com/misospace/alert-triage/commit/81b2fee9a9fff696671b95dfb2e5867c173f7354))
* **github:** open PRs for fix proposals ([382b7cf](https://github.com/misospace/alert-triage/commit/382b7cf340c01ce6e275b37ec91526aa979b883e))
* query Prometheus-compatible backend for metric evidence ([ed4620c](https://github.com/misospace/alert-triage/commit/ed4620c8a9cf964ce5aa2122892423d513253801))
* query Prometheus-compatible backend for metric evidence ([9608127](https://github.com/misospace/alert-triage/commit/960812796dc03e7f36b720c2ddcf5771cd836eb8)), closes [#30](https://github.com/misospace/alert-triage/issues/30)


### Bug Fixes

* **ci:** sync Go toolchain versions ([6b8ed90](https://github.com/misospace/alert-triage/commit/6b8ed90cf58fbd5d4336df115294f87f22cd1dd8))
* copy go.sum into the builder stage ([f5523cb](https://github.com/misospace/alert-triage/commit/f5523cbe4ac8f2f8be32f3a67299cf9464570c37))
* format new tests ([6dc2ebe](https://github.com/misospace/alert-triage/commit/6dc2ebe60f5d1ade9842fc49e06519edf05296cb))
* format report test ([179667f](https://github.com/misospace/alert-triage/commit/179667f4c61c412e3e99b53f38d57c8fe7ddc546))
* **github:** harden PR path checks ([f25b767](https://github.com/misospace/alert-triage/commit/f25b767e8d867baf59d108922aecc4a9ab129f17))
* **http:** require WEBHOOK_TOKEN on /recent and /metrics ([5b55016](https://github.com/misospace/alert-triage/commit/5b550169f1f7afe80b800209536fa9a8b8f68d4d))
* **http:** require WEBHOOK_TOKEN on /recent and /metrics ([2b37335](https://github.com/misospace/alert-triage/commit/2b373353270a1e3e7847916d18591f4eb66e0264)), closes [#64](https://github.com/misospace/alert-triage/issues/64)
* pass prom to the shutdown drain and gofmt metrics_test ([8d5ada6](https://github.com/misospace/alert-triage/commit/8d5ada6695e476697d6ec67c7eb413fe8d3ca828))
* remove invalid report field ([e25ee8a](https://github.com/misospace/alert-triage/commit/e25ee8aaf815890fd45ff823b161b670dd39e3c0))
* resolve issue [#63](https://github.com/misospace/alert-triage/issues/63) ([b7b4fd1](https://github.com/misospace/alert-triage/commit/b7b4fd1697b75632f569d54b4db578387da752be))
* resolve issue [#65](https://github.com/misospace/alert-triage/issues/65) ([02199f0](https://github.com/misospace/alert-triage/commit/02199f01e211843e93b642457a3b7724e17e0a84))
* resolve issue [#65](https://github.com/misospace/alert-triage/issues/65) ([c6a3c3e](https://github.com/misospace/alert-triage/commit/c6a3c3e02667fabc54c661e60d88f12875ac8f24))
* **shutdown:** stop issuing narrate calls once the drain deadline is spent ([938fba4](https://github.com/misospace/alert-triage/commit/938fba4d6ddb86c5c90d9d924619cf82c9b2624b))
* **shutdown:** stop issuing narrate calls once the drain deadline is spent ([028bb99](https://github.com/misospace/alert-triage/commit/028bb99ccebf9f236cd6fe1564224a9d99d34ba0)), closes [#61](https://github.com/misospace/alert-triage/issues/61)
* skip Succeeded pods and score unhealthy pods by severity ([a8ee4ae](https://github.com/misospace/alert-triage/commit/a8ee4ae0b63a5595c22a348bd1a1a16457f5fa25)), closes [#38](https://github.com/misospace/alert-triage/issues/38)


### Chores

* **container:** update image gcr.io/distroless/static-debian13 (f7f8f72 → 1c2c046) ([31c02c1](https://github.com/misospace/alert-triage/commit/31c02c1a173ae258ad6318c8e11384bfd239c8b2))
* **container:** update image gcr.io/distroless/static-debian13 (f7f8f72 → 1c2c046) ([ab63706](https://github.com/misospace/alert-triage/commit/ab63706869a6db6567ec5c43be38f765704f33b9))


### Documentation

* issue contract for the autonomous loop ([71803ec](https://github.com/misospace/alert-triage/commit/71803ece63d72c5db228f0260855086dbbbae315))
* issue contract for the autonomous loop (template + AGENTS.md) ([f73a454](https://github.com/misospace/alert-triage/commit/f73a4540e7c809d20359058175908a81a371d02f))
