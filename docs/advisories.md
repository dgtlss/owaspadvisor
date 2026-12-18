# Advisory catalogue

Bundled guidance 1.1.0 covers 392 checklists across 52 Composer packages. A shared advisory appears under each relevant package. The links open the original notices.

Run `php artisan owasp:advisories <ID>` for the evidence checklist or `php artisan owasp:advisories --package=laravel/framework` to browse one package. See [reviewing advisories](assessments.md#remediation-and-warden) for filters and optional Warden linking. Catalogue entries alone do not indicate exposure.

## backpack/crud

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2018-20962](https://github.com/advisories/GHSA-6gfm-gpr3-8wh9) | A05 | CRUD output encoding |
| [CVE-2022-31114](https://github.com/advisories/GHSA-m8xx-3x29-84h8) | A05 | Admin panel rendering |
| [CVE-2026-54175](https://github.com/advisories/GHSA-xpv2-hrfc-hw62) | A07 | Password change permissions |
| [CVE-2026-54176](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-9fw9-8c49-qch8) | A07 | Account email changes |
| [CVE-2026-54177](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8q2w-pv9p-mjvc) | A05 | Public file extensions |
| [CVE-2026-54178](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8xjm-wqrp-2f25) | A01 | Upload removal permissions |
| [CVE-2026-54179](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8hw4-7qjr-3wxg) | A05 | Inline image validation |
| [CVE-2026-54180](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-vgmv-8xjc-6rch) | A01 | Panel record scopes |
| [CVE-2026-54181](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-mmg4-322v-6jvc) | A05 | CRUD colour values |
| [CVE-2026-54182](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-mrc5-3mm3-45c5) | A05 | Statistics collection commands |
| [CVE-2026-57570](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-42vx-43vc-x6pr) | A01 | Related record reassignment |

## dedoc/scramble

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-44262](https://github.com/dedoc/scramble/security/advisories/GHSA-4rm2-28vj-fj39) | A05 | API documentation validation rules |

## doctrine/dbal

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2021-43608](https://github.com/doctrine/dbal/security/advisories/GHSA-r7cj-8hjg-x622) | A05 | Query limit construction |
| [GHSA-76w8-mqx4-wjrf](https://github.com/advisories/GHSA-76w8-mqx4-wjrf) | A05 | Database query construction |

## dompdf/dompdf

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2010-4879](https://github.com/advisories/GHSA-48r9-4v93-x4wh) | A05 | Legacy PDF entry point |
| [CVE-2014-2383](https://github.com/advisories/GHSA-qr6q-w4gj-3865) | A01 | PDF source file access |
| [CVE-2014-5011](https://github.com/advisories/GHSA-jwf8-mjj8-r8hq) | A01 | Rendered document disclosure |
| [CVE-2014-5012](https://github.com/advisories/GHSA-q83c-64c9-c42m) | A06 | Legacy PDF rendering |
| [CVE-2014-5013](https://github.com/advisories/GHSA-jjwj-w3gc-gcw4) | A05 | Legacy PDF execution settings |
| [CVE-2021-3838](https://github.com/advisories/GHSA-577p-7j7h-2jgf) | A08 | PDF resource decoding |
| [CVE-2021-3902](https://github.com/advisories/GHSA-3vjh-xrhf-v9xh) | A05 | XML resources in PDFs |
| [CVE-2022-0085](https://github.com/advisories/GHSA-pf6p-25r2-fx45) | A01 | PDF network access |
| [CVE-2022-2400](https://github.com/advisories/GHSA-5qj8-6xxj-hp9h) | A01 | Legacy PDF root checks |
| [CVE-2022-28368](https://github.com/advisories/GHSA-x752-qjv4-c4hc) | A05 | Remote font processing |
| [CVE-2022-41343](https://github.com/advisories/GHSA-6x28-7h8c-chx4) | A01 | Document resource inclusion |
| [CVE-2023-23924](https://github.com/advisories/GHSA-3cw5-7cxw-v5qg) | A01 | SVG resource protocols |
| [CVE-2023-24813](https://github.com/advisories/GHSA-56gj-mvh6-rp75) | A01 | Nested SVG resource destinations |
| [CVE-2023-50262](https://github.com/advisories/GHSA-3qx2-6f78-w2j2) | A06 | Nested SVG rendering |
| [CVE-2026-55554](https://github.com/dompdf/dompdf/security/advisories/GHSA-wvh6-f5jh-8gw4) | A01 | Renderer root isolation |
| [CVE-2026-55555](https://github.com/dompdf/dompdf/security/advisories/GHSA-7x2p-4jvh-6384) | A01 | Font resource privacy |
| [CVE-2026-56722](https://github.com/dompdf/dompdf/security/advisories/GHSA-cx96-42px-69fm) | A01 | Inline SVG file references |
| [CVE-2026-59941](https://github.com/advisories/GHSA-8hg6-c449-896m) | A06 | Declared bitmap dimensions |
| [CVE-2026-59942](https://github.com/dompdf/dompdf/security/advisories/GHSA-f5gf-2cj8-52g2) | A06 | Bitmap allocation limits |
| [CVE-2026-59943](https://github.com/dompdf/dompdf/security/advisories/GHSA-j8qw-6jw8-r297) | A01 | Embedded SVG file privacy |

## facade/ignition

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2020-13909](https://github.com/advisories/GHSA-m5v7-pr32-mjx2) | A02 | Ignition solution execution |
| [CVE-2021-3129](https://github.com/advisories/GHSA-4qwp-7c67-jmcc) | A02 | Ignition diagnostic actions |
| [CVE-2021-43996](https://github.com/advisories/GHSA-vhrp-8qx4-vr6c) | A02 | Ignition route permissions |

## filament/actions

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-51758](https://github.com/advisories/GHSA-4hxw-gc2q-f6f3) | A01 | Export download privacy |
| [CVE-2026-48067](https://github.com/advisories/GHSA-7q3w-xqjw-g3cr) | A01 | Record association scopes |
| [GHSA-48v4-qfrc-cp5m](https://github.com/filamentphp/filament/security/advisories/GHSA-48v4-qfrc-cp5m) | A01 | Disabled action fields |
| [GHSA-fmr3-x9wj-2j25](https://github.com/filamentphp/filament/security/advisories/GHSA-fmr3-x9wj-2j25) | A05 | Generated spreadsheet exports |
| [GHSA-hg8c-74fp-56wv](https://github.com/filamentphp/filament/security/advisories/GHSA-hg8c-74fp-56wv) | A01 | Record creation relationships |
| [GHSA-qv43-q4qj-j3gv](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | Relationship pivot privacy |
| [GHSA-qvqf-qc49-v7f8](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | Mounted action permissions |

## filament/filament

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2025-67507](https://github.com/advisories/GHSA-pvcv-q3q7-266g) | A07 | Simultaneous recovery attempts |
| [CVE-2026-104181](https://github.com/advisories/GHSA-7m6h-rg42-m449) | A07 | Panel factor management |
| [CVE-2026-48166](https://github.com/advisories/GHSA-5w46-g9pq-wh6f) | A07 | Panel account privacy |
| [CVE-2026-48500](https://github.com/advisories/GHSA-44wp-g8f4-f4v5) | A05 | Panel authentication uploads |
| [CVE-2026-48505](https://github.com/advisories/GHSA-mc5j-f6wx-h9qh) | A07 | Recovery code consumption |
| [CVE-2026-77567](https://github.com/advisories/GHSA-52xp-w8hr-xv3c) | A07 | Recovery fallback enforcement |
| [CVE-2026-84306](https://github.com/advisories/GHSA-r3j6-gpjw-qfjr) | A07 | Authenticator code freshness |
| [CVE-2026-84307](https://github.com/advisories/GHSA-xwpv-pqxp-5v36) | A07 | Panel login responses |
| [GHSA-55rq-957v-cqc2](https://github.com/filamentphp/filament/security/advisories/GHSA-55rq-957v-cqc2) | A07 | Login input errors |
| [GHSA-6p72-cx74-63f5](https://github.com/filamentphp/filament/security/advisories/GHSA-6p72-cx74-63f5) | A01 | Open pages after scope changes |
| [GHSA-9f9v-vm6w-3wx6](https://github.com/filamentphp/filament/security/advisories/GHSA-9f9v-vm6w-3wx6) | A05 | Tenant name tooltips |
| [GHSA-f8rw-5vfc-g5x5](https://github.com/filamentphp/filament/security/advisories/GHSA-f8rw-5vfc-g5x5) | A07 | Queued email verification |
| [GHSA-gp6w-mvvj-9vxp](https://github.com/filamentphp/filament/security/advisories/GHSA-gp6w-mvvj-9vxp) | A01 | Bundled panel requests |
| [GHSA-jpwg-8rw9-v3jj](https://github.com/filamentphp/filament/security/advisories/GHSA-jpwg-8rw9-v3jj) | A07 | Multi-panel email verification |

## filament/forms

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-55409](https://github.com/advisories/GHSA-m9cv-24rx-8mv7) | A05 | Disabled rich text fields |
| [GHSA-3mm4-j4v5-px8p](https://github.com/filamentphp/filament/security/advisories/GHSA-3mm4-j4v5-px8p) | A05 | Mention attribute rendering |
| [GHSA-9g92-9qj5-cqjc](https://github.com/filamentphp/filament/security/advisories/GHSA-9g92-9qj5-cqjc) | A05 | Custom block previews |
| [GHSA-h942-2fcp-6xcf](https://github.com/filamentphp/filament/security/advisories/GHSA-h942-2fcp-6xcf) | A01 | Rich text attachment privacy |
| [GHSA-j9c5-cjrv-grm4](https://github.com/filamentphp/filament/security/advisories/GHSA-j9c5-cjrv-grm4) | A05 | Rich text editor input |
| [GHSA-p7xm-2qqv-j6pp](https://github.com/filamentphp/filament/security/advisories/GHSA-p7xm-2qqv-j6pp) | A06 | Repeater item keys |
| [GHSA-q2ph-j76w-c7qx](https://github.com/filamentphp/filament/security/advisories/GHSA-q2ph-j76w-c7qx) | A05 | Uploaded file previews |
| [GHSA-qv43-q4qj-j3gv](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | Relationship pivot privacy |
| [GHSA-qvqf-qc49-v7f8](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | Mounted action permissions |

## filament/infolists

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-47186](https://github.com/advisories/GHSA-9h9q-qhxg-89xr) | A05 | Colour columns and entries |
| [CVE-2026-48167](https://github.com/advisories/GHSA-3fc8-8hp6-6jr4) | A05 | Image columns and entries |
| [GHSA-qvqf-qc49-v7f8](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | Mounted action permissions |

## filament/notifications

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-qx7h-xx2w-hx75](https://github.com/filamentphp/filament/security/advisories/GHSA-qx7h-xx2w-hx75) | A06 | Notification message processing |

## filament/support

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-fr8x-76r5-v8vj](https://github.com/filamentphp/filament/security/advisories/GHSA-fr8x-76r5-v8vj) | A05 | Palette style rendering |

## filament/tables

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-47186](https://github.com/advisories/GHSA-9h9q-qhxg-89xr) | A05 | Colour columns and entries |
| [CVE-2026-33080](https://github.com/advisories/GHSA-vv3x-j2x5-36jc) | A05 | Range and value summaries |
| [CVE-2026-48067](https://github.com/advisories/GHSA-7q3w-xqjw-g3cr) | A01 | Record association scopes |
| [CVE-2026-48167](https://github.com/advisories/GHSA-3fc8-8hp6-6jr4) | A05 | Image columns and entries |
| [GHSA-qv43-q4qj-j3gv](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | Relationship pivot privacy |
| [GHSA-qvqf-qc49-v7f8](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | Mounted action permissions |

## firebase/php-jwt

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2021-46743](https://github.com/advisories/GHSA-8xf4-w7qw-pjjw) | A04 | JWT algorithm selection |
| [CVE-2025-45769](https://github.com/advisories/GHSA-2x45-7fc3-mxwq) | A04 | JWT key strength |
| [GHSA-h533-5v22-8vcp](https://github.com/advisories/GHSA-h533-5v22-8vcp) | A04 | Legacy JWT verification |

## guzzlehttp/guzzle

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2016-5385](https://github.com/advisories/GHSA-m6ch-gg5f-wxx3) | A02 | Server request proxy variables |
| [CVE-2022-29248](https://github.com/guzzle/guzzle/security/advisories/GHSA-cwmx-hcrq-mhc3) | A07 | Cross-domain cookie isolation |
| [CVE-2022-31042](https://github.com/guzzle/guzzle/security/advisories/GHSA-f2wf-25xc-69c9) | A07 | Cookie forwarding on redirects |
| [CVE-2022-31043](https://github.com/guzzle/guzzle/security/advisories/GHSA-w248-ffj2-4v5q) | A07 | Redirect transport security |
| [CVE-2022-31090](https://github.com/guzzle/guzzle/security/advisories/GHSA-25mq-v84q-4j7r) | A07 | cURL authentication settings |
| [CVE-2022-31091](https://github.com/guzzle/guzzle/security/advisories/GHSA-q559-8m2m-g699) | A07 | Redirect port changes |
| [CVE-2026-55568](https://github.com/guzzle/guzzle/security/advisories/GHSA-wpwq-4j6v-78m3) | A04 | HTTPS proxy negotiation |
| [CVE-2026-55767](https://github.com/guzzle/guzzle/security/advisories/GHSA-cwxw-98qj-8qjx) | A07 | Empty domain labels |
| [CVE-2026-59883](https://github.com/guzzle/guzzle/security/advisories/GHSA-g446-98w2-8p5w) | A07 | IP address cookie scope |
| [CVE-2026-67339](https://github.com/guzzle/guzzle/security/advisories/GHSA-94pj-82f3-465w) | A07 | Proxy authorisation headers |
| [CVE-2026-67353](https://github.com/guzzle/guzzle/security/advisories/GHSA-f283-ghqc-fg79) | A06 | Response cookie storage |
| [CVE-2026-67354](https://github.com/guzzle/guzzle/security/advisories/GHSA-h95v-h523-3mw8) | A07 | Redirect referrer privacy |
| [CVE-2026-67355](https://github.com/guzzle/guzzle/security/advisories/GHSA-wm3w-8rrp-j577) | A07 | Host-only cookie persistence |
| [CVE-2026-69245](https://github.com/guzzle/guzzle/security/advisories/GHSA-f7vp-7xgx-4w4r) | A07 | Normalised cookie domain scope |
| [CVE-2026-69246](https://github.com/guzzle/guzzle/security/advisories/GHSA-v5mv-p594-2x33) | A01 | Hostname canonicalisation |
| [GHSA-2g6w-c7gx-fxj8](https://github.com/guzzle/guzzle/security/advisories/GHSA-2g6w-c7gx-fxj8) | A01 | URI round trips |
| [GHSA-fhrc-5gm6-wm85](https://github.com/guzzle/guzzle/security/advisories/GHSA-fhrc-5gm6-wm85) | A07 | Tunnel credential isolation |
| [GHSA-gqx6-m769-3x35](https://github.com/guzzle/guzzle/security/advisories/GHSA-gqx6-m769-3x35) | A07 | Request target fragments |
| [GHSA-hpvq-6rrx-pc47](https://github.com/guzzle/guzzle/security/advisories/GHSA-hpvq-6rrx-pc47) | A01 | Bracketed endpoint validation |
| [GHSA-jxpx-53gf-mvvw](https://github.com/guzzle/guzzle/security/advisories/GHSA-jxpx-53gf-mvvw) | A02 | CLI worker proxy settings |
| [GHSA-q8h8-pjjq-cq2h](https://github.com/guzzle/guzzle/security/advisories/GHSA-q8h8-pjjq-cq2h) | A02 | Outbound proxy configuration |
| [GHSA-q8xj-qg45-4pvq](https://github.com/guzzle/guzzle/security/advisories/GHSA-q8xj-qg45-4pvq) | A05 | Response header parsing |

## guzzlehttp/psr7

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2022-24775](https://github.com/guzzle/psr7/security/advisories/GHSA-q7rv-6hp3-vh96) | A05 | HTTP field parsing |
| [CVE-2023-29197](https://github.com/guzzle/psr7/security/advisories/GHSA-wxmh-65f7-jcvw) | A05 | PSR-7 header validation |
| [CVE-2026-48998](https://github.com/guzzle/psr7/security/advisories/GHSA-34xg-wgjx-8xph) | A01 | URI authority parsing |
| [CVE-2026-49214](https://github.com/guzzle/psr7/security/advisories/GHSA-hq7v-mx3g-29hw) | A05 | URI host serialisation |
| [CVE-2026-55766](https://github.com/guzzle/psr7/security/advisories/GHSA-vm85-hxw5-5432) | A05 | HTTP start lines |
| [CVE-2026-59882](https://github.com/guzzle/psr7/security/advisories/GHSA-c2w2-prh8-qm98) | A01 | PSR-7 host syntax |
| [GHSA-jwvc-hj95-82hh](https://github.com/guzzle/psr7/security/advisories/GHSA-jwvc-hj95-82hh) | A01 | PSR-7 bracketed hosts |

## laravel/ai

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-5f33-rwrf-x7hf](https://github.com/laravel/ai/security/advisories/GHSA-5f33-rwrf-x7hf) | A06 | AI attachment downloads |
| [GHSA-6qhr-3g93-pxhw](https://github.com/laravel/ai/security/advisories/GHSA-6qhr-3g93-pxhw) | A01 | AI file retrieval |

## laravel/boost

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-wfwj-59cq-jf3f](https://github.com/laravel/boost/security/advisories/GHSA-wfwj-59cq-jf3f) | A01 | Boost database permissions |

## laravel/cashier

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-86h9-vm62-7h7r](https://github.com/laravel/cashier-stripe/security/advisories/GHSA-86h9-vm62-7h7r) | A01 | Cashier return destinations |

## laravel/fortify

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2022-25838](https://github.com/advisories/GHSA-6w4v-qr4m-97gg) | A07 | Fortify second factor enforcement |

## laravel/framework

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2017-14775](https://github.com/advisories/GHSA-c2v7-j5gq-wcq4) | A07 | Remember-me token comparison |
| [CVE-2017-9303](https://github.com/advisories/GHSA-rc8x-jrrc-frfv) | A02 | Password reset destination |
| [CVE-2018-15133](https://github.com/advisories/GHSA-qvqm-h22r-4cp9) | A08 | Encrypted request state |
| [CVE-2019-9081](https://github.com/advisories/GHSA-pfg4-p438-p874) | A08 | Serialised framework state |
| [CVE-2020-19316](https://github.com/advisories/GHSA-w2pm-r78h-4m7v) | A05 | Framework command arguments |
| [CVE-2020-24941](https://github.com/advisories/GHSA-w68r-5p45-5rqp) | A01 | Guarded JSON attributes |
| [CVE-2021-21263](https://github.com/advisories/GHSA-3p32-j457-pg5x) | A05 | Legacy query bindings |
| [CVE-2021-43808](https://github.com/laravel/framework/security/advisories/GHSA-66hf-2p6w-jqfw) | A05 | Blade output encoding |
| [CVE-2024-13918](https://github.com/advisories/GHSA-546h-56qp-8jmw) | A02 | Request values on error pages |
| [CVE-2024-13919](https://github.com/advisories/GHSA-83wp-f5c3-hqqr) | A02 | Route values on error pages |
| [CVE-2024-52301](https://github.com/advisories/GHSA-gv7v-rgg6-548h) | A02 | Application environment selection |
| [CVE-2025-27515](https://github.com/laravel/framework/security/advisories/GHSA-78fx-h6xr-vch4) | A05 | File validation on intake |
| [CVE-2026-102279](https://github.com/laravel/framework/security/advisories/GHSA-jh5r-qr3c-85q8) | A02 | Diagnostic page information |
| [CVE-2026-114508](https://github.com/laravel/framework/security/advisories/GHSA-5wcm-3v2w-8362) | A01 | Relationship mutation permissions |
| [CVE-2026-114509](https://github.com/laravel/framework/security/advisories/GHSA-f9x3-7vq9-cph6) | A07 | API token guard |
| [CVE-2026-128083](https://github.com/laravel/framework/security/advisories/GHSA-63hm-g96r-2m2q) | A05 | Concurrent task output |
| [CVE-2026-142610](https://github.com/laravel/framework/security/advisories/GHSA-c25c-x5r7-2v5m) | A06 | Numeric field validation |
| [CVE-2026-142611](https://github.com/laravel/framework/security/advisories/GHSA-cq3g-fj94-c8p3) | A06 | Blank array keys |
| [CVE-2026-142612](https://github.com/laravel/framework/security/advisories/GHSA-8h64-cpq2-9h2g) | A06 | JSON request processing |
| [CVE-2026-142622](https://github.com/laravel/framework/security/advisories/GHSA-ww2c-pqp9-rvrq) | A07 | Broadcasting authorisation responses |
| [CVE-2026-142623](https://github.com/laravel/framework/security/advisories/GHSA-cgwv-q695-mj8g) | A06 | JSON schema reference depth |
| [CVE-2026-142624](https://github.com/laravel/framework/security/advisories/GHSA-f3ph-5p6j-34xr) | A06 | Optional nested input |
| [CVE-2026-142625](https://github.com/laravel/framework/security/advisories/GHSA-cvfq-f547-rv2g) | A06 | Email domain validation |
| [CVE-2026-142626](https://github.com/laravel/framework/security/advisories/GHSA-5xc4-gpwg-p8wq) | A05 | Cached Markdown views |
| [CVE-2026-142634](https://github.com/laravel/framework/security/advisories/GHSA-6pxv-c29g-cc5h) | A01 | Eloquent attribute normalisation |
| [CVE-2026-142635](https://github.com/laravel/framework/security/advisories/GHSA-559m-v249-7qw2) | A02 | Forge and Vapor proxy detection |
| [CVE-2026-142636](https://github.com/laravel/framework/security/advisories/GHSA-vfxr-r8f8-gfmp) | A07 | Sanctum identity in eager loading |
| [CVE-2026-142637](https://github.com/laravel/framework/security/advisories/GHSA-ch34-gjmh-c4hp) | A05 | Database validation predicates |
| [CVE-2026-142638](https://github.com/laravel/framework/security/advisories/GHSA-9966-43cq-4mpr) | A05 | Dynamic Blade bindings |
| [CVE-2026-142641](https://github.com/laravel/framework/security/advisories/GHSA-hxc4-wvjf-r59p) | A05 | File and form field collisions |
| [CVE-2026-142642](https://github.com/laravel/framework/security/advisories/GHSA-hv67-wfqj-w9xv) | A05 | Stringable Blade attributes |
| [CVE-2026-142643](https://github.com/laravel/framework/security/advisories/GHSA-wwq3-m3j5-wv66) | A06 | Database existence checks |
| [CVE-2026-142644](https://github.com/laravel/framework/security/advisories/GHSA-h84h-g58v-xg2h) | A06 | Decimal validation |
| [CVE-2026-142645](https://github.com/laravel/framework/security/advisories/GHSA-v5ch-g375-82r6) | A08 | Temporary link expiry |
| [CVE-2026-142647](https://github.com/laravel/framework/security/advisories/GHSA-6rv8-qj5v-p8ch) | A08 | Signed links with numeric keys |
| [CVE-2026-142648](https://github.com/laravel/framework/security/advisories/GHSA-gvpq-g4gw-8p4x) | A08 | Signed storage operations |
| [CVE-2026-142649](https://github.com/laravel/framework/security/advisories/GHSA-h2hg-mfj4-rg7q) | A06 | Enumerated field types |
| [CVE-2026-142650](https://github.com/laravel/framework/security/advisories/GHSA-hmj2-jgmw-v4m4) | A05 | PostgreSQL query grammar |
| [CVE-2026-48019](https://github.com/laravel/framework/security/advisories/GHSA-5vg9-5847-vvmq) | A05 | Email rule boundaries |
| [CVE-2026-48041](https://github.com/laravel/framework/security/advisories/GHSA-crmm-hgp2-wgrp) | A08 | Signed route paths |
| [GHSA-44pg-c29v-hp6r](https://github.com/advisories/GHSA-44pg-c29v-hp6r) | A01 | Guarded model properties |
| [GHSA-4829-mfp9-g3rr](https://github.com/laravel/framework/security/advisories/GHSA-4829-mfp9-g3rr) | A05 | Eloquent relationship operators |
| [GHSA-4mg9-vhxq-vm7j](https://github.com/laravel/framework/security/advisories/GHSA-4mg9-vhxq-vm7j) | A05 | SQL Server pagination |
| [GHSA-584h-q53v-xhgf](https://github.com/laravel/framework/security/advisories/GHSA-584h-q53v-xhgf) | A02 | Trusted proxy handling and generated recovery links |
| [GHSA-58jq-583v-r2jw](https://github.com/laravel/framework/security/advisories/GHSA-58jq-583v-r2jw) | A05 | Markdown mail attributes |
| [GHSA-6jvx-8ch9-j2jr](https://github.com/advisories/GHSA-6jvx-8ch9-j2jr) | A08 | Cookie serialisation |
| [GHSA-7852-w36x-6mf6](https://github.com/advisories/GHSA-7852-w36x-6mf6) | A04 | Encryption failure handling |
| [GHSA-95r9-r7qm-3h5q](https://github.com/laravel/framework/security/advisories/GHSA-95r9-r7qm-3h5q) | A06 | Wildcard validation messages |
| [GHSA-c7rh-m4h3-jw44](https://github.com/laravel/framework/security/advisories/GHSA-c7rh-m4h3-jw44) | A06 | Distinct values under Unicode keys |
| [GHSA-fm9p-5jp3-v552](https://github.com/laravel/framework/security/advisories/GHSA-fm9p-5jp3-v552) | A01 | Same-origin redirects |
| [GHSA-ghf7-h74p-xxrm](https://github.com/laravel/framework/security/advisories/GHSA-ghf7-h74p-xxrm) | A05 | Vite asset attributes |
| [GHSA-hr84-34m6-4g4j](https://github.com/laravel/framework/security/advisories/GHSA-hr84-34m6-4g4j) | A02 | Client address attribution |
| [GHSA-jrc9-gpx2-4p3r](https://github.com/laravel/framework/security/advisories/GHSA-jrc9-gpx2-4p3r) | A06 | Collection uniqueness checks |
| [GHSA-mgcq-m6gm-6rf9](https://github.com/laravel/framework/security/advisories/GHSA-mgcq-m6gm-6rf9) | A02 | Forwarded prefixes on recovery links |
| [GHSA-p62r-7637-3wwc](https://github.com/advisories/GHSA-p62r-7637-3wwc) | A07 | Authentication cookie integrity |
| [GHSA-qm5c-m76r-2hfr](https://github.com/advisories/GHSA-qm5c-m76r-2hfr) | A08 | Cookie-backed sessions |
| [GHSA-rj3w-99gc-8j58](https://github.com/advisories/GHSA-rj3w-99gc-8j58) | A01 | Legacy bulk assignment |
| [GHSA-vr95-p7q6-8m9q](https://github.com/advisories/GHSA-vr95-p7q6-8m9q) | A05 | Blade view interpolation |
| [GHSA-w89r-9vfr-qfrm](https://github.com/laravel/framework/security/advisories/GHSA-w89r-9vfr-qfrm) | A06 | Unnamed collection fields |
| [GHSA-x7p5-p2c9-phvg](https://github.com/laravel/framework/security/advisories/GHSA-x7p5-p2c9-phvg) | A05 | Query builder binding order |

## laravel/mcp

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-m25c-38v7-94p8](https://github.com/laravel/mcp/security/advisories/GHSA-m25c-38v7-94p8) | A01 | MCP identity discovery |
| [GHSA-mx2h-h55v-pm44](https://github.com/laravel/mcp/security/advisories/GHSA-mx2h-h55v-pm44) | A01 | MCP OAuth callback destinations |
| [GHSA-xm6v-m5jf-fqcc](https://github.com/laravel/mcp/security/advisories/GHSA-xm6v-m5jf-fqcc) | A01 | Remote MCP redirects |

## laravel/octane

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-396r-7jjx-8459](https://github.com/laravel/octane/security/advisories/GHSA-396r-7jjx-8459) | A05 | Octane worker shutdown |
| [GHSA-g244-w449-jcx7](https://github.com/laravel/octane/security/advisories/GHSA-g244-w449-jcx7) | A01 | Octane static file handler |
| [GHSA-gvp9-g499-rw9p](https://github.com/laravel/octane/security/advisories/GHSA-gvp9-g499-rw9p) | A01 | Octane directory isolation |
| [GHSA-jvh6-jxf4-w87j](https://github.com/laravel/octane/security/advisories/GHSA-jvh6-jxf4-w87j) | A02 | Swoole request metadata |

## laravel/passport

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-39976](https://github.com/laravel/passport/security/advisories/GHSA-349c-2h2f-mxf6) | A07 | Passport machine credentials |

## laravel/pulse

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-55661](https://github.com/laravel/pulse/security/advisories/GHSA-8vwh-pr89-4mw2) | A01 | Pulse query methods |
| [GHSA-4gv4-gq23-v77p](https://github.com/laravel/pulse/security/advisories/GHSA-4gv4-gq23-v77p) | A01 | Pulse dashboard middleware |

## laravel/reverb

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-50347](https://github.com/laravel/reverb/security/advisories/GHSA-pfrr-xvrf-pxjx) | A08 | Broadcast API authentication |
| [CVE-2026-23524](https://github.com/laravel/reverb/security/advisories/GHSA-m27r-m6rx-mhm4) | A08 | Redis scaling messages |
| [GHSA-7h55-x58f-7jm7](https://github.com/laravel/reverb/security/advisories/GHSA-7h55-x58f-7jm7) | A10 | Reverb cross-node event handling |
| [GHSA-86r2-wh6c-62v8](https://github.com/laravel/reverb/security/advisories/GHSA-86r2-wh6c-62v8) | A06 | Reverb channel subscriptions |
| [GHSA-j4w9-pvrg-rwjp](https://github.com/laravel/reverb/security/advisories/GHSA-j4w9-pvrg-rwjp) | A08 | Broadcast API signature freshness |
| [GHSA-jg2j-vmc9-5m2p](https://github.com/laravel/reverb/security/advisories/GHSA-jg2j-vmc9-5m2p) | A06 | Reverb connection capacity |
| [GHSA-qg34-wrrv-xfp2](https://github.com/laravel/reverb/security/advisories/GHSA-qg34-wrrv-xfp2) | A01 | Reverb client events |

## laravel/socialite

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-7fjv-25q9-2w88](https://github.com/advisories/GHSA-7fjv-25q9-2w88) | A07 | Socialite callback state |
| [GHSA-h97c-qp24-439v](https://github.com/advisories/GHSA-h97c-qp24-439v) | A07 | Socialite state generation |

## laravel/valet

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-r2xh-3574-hpqv](https://github.com/laravel/valet/security/advisories/GHSA-r2xh-3574-hpqv) | A01 | Valet development document root |

## lcobucci/jwt

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2021-41106](https://github.com/lcobucci/jwt/security/advisories/GHSA-7322-jrq4-x5hf) | A04 | File-backed HMAC keys |
| [GHSA-g3gx-p6xp-9gxq](https://github.com/lcobucci/jwt/security/advisories/GHSA-g3gx-p6xp-9gxq) | A04 | ECDSA verification errors |

## league/commonmark

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2018-20583](https://github.com/advisories/GHSA-qx76-c53f-5c7q) | A05 | Link scheme controls |
| [CVE-2019-10010](https://github.com/advisories/GHSA-3v43-877x-qgmq) | A05 | Markdown entity encoding |
| [CVE-2025-46734](https://github.com/thephpleague/commonmark/security/advisories/GHSA-3527-qv2q-pfvx) | A05 | Markdown attribute extension |
| [CVE-2026-30838](https://github.com/thephpleague/commonmark/security/advisories/GHSA-4v6x-c7xx-hw9f) | A05 | Raw tag filtering |
| [CVE-2026-33347](https://github.com/thephpleague/commonmark/security/advisories/GHSA-hh8v-hgvp-g3f5) | A01 | Markdown embed destinations |
| [CVE-2026-71478](https://github.com/thephpleague/commonmark/security/advisories/GHSA-29pj-957v-52mc) | A05 | Embedded Markdown links |
| [CVE-2026-71488](https://github.com/thephpleague/commonmark/security/advisories/GHSA-2q4p-g7hv-5rgv) | A06 | Markdown parser workload |
| [CVE-2026-86428](https://github.com/thephpleague/commonmark/security/advisories/GHSA-8rr7-cvq3-gmfh) | A06 | Markdown attribute counts |
| [GHSA-3q6v-r5mr-hxv8](https://github.com/thephpleague/commonmark/security/advisories/GHSA-3q6v-r5mr-hxv8) | A06 | Markdown table detection |
| [GHSA-8q9g-2c37-97xp](https://github.com/thephpleague/commonmark/security/advisories/GHSA-8q9g-2c37-97xp) | A06 | Markdown attribute lists |
| [GHSA-97jj-33gv-5xf9](https://github.com/thephpleague/commonmark/security/advisories/GHSA-97jj-33gv-5xf9) | A05 | Raw HTML suppression |
| [GHSA-c2pc-g5qf-rfrf](https://github.com/thephpleague/commonmark/security/advisories/GHSA-c2pc-g5qf-rfrf) | A06 | Markdown complexity |
| [GHSA-f8fg-pg57-v4j8](https://github.com/thephpleague/commonmark/security/advisories/GHSA-f8fg-pg57-v4j8) | A05 | Markdown event attributes |
| [GHSA-g2gp-3wwq-f4ph](https://github.com/thephpleague/commonmark/security/advisories/GHSA-g2gp-3wwq-f4ph) | A06 | Adjacent inline attributes |
| [GHSA-h4px-59g8-q37c](https://github.com/thephpleague/commonmark/security/advisories/GHSA-h4px-59g8-q37c) | A06 | Markdown delimiter limits |
| [GHSA-j8pm-gj4c-rq4x](https://github.com/thephpleague/commonmark/security/advisories/GHSA-j8pm-gj4c-rq4x) | A06 | Fences and reference links |
| [GHSA-jfm3-95jq-q3rf](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jfm3-95jq-q3rf) | A06 | Footnote definitions |
| [GHSA-jj45-w5cj-2hc8](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jj45-w5cj-2hc8) | A06 | Markdown expression processing |
| [GHSA-jjv6-8j6v-6j52](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jjv6-8j6v-6j52) | A06 | Typography and attribute extensions |
| [GHSA-mh25-x5hq-wrqp](https://github.com/thephpleague/commonmark/security/advisories/GHSA-mh25-x5hq-wrqp) | A06 | Heading identifier generation |
| [GHSA-mj63-m3rc-8ppr](https://github.com/thephpleague/commonmark/security/advisories/GHSA-mj63-m3rc-8ppr) | A06 | Markdown XML output |

## league/flysystem

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2021-32708](https://github.com/thephpleague/flysystem/security/advisories/GHSA-9f46-5r25-5wfm) | A01 | Concurrent file writes |
| [CVE-2026-102601](https://github.com/advisories/GHSA-cxf4-7mrp-vvpr) | A01 | Flysystem path normalisation |

## livewire/livewire

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-21504](https://github.com/advisories/GHSA-389c-cf87-qmwj) | A05 | Livewire output encoding |
| [CVE-2024-47823](https://github.com/livewire/livewire/security/advisories/GHSA-f3cx-396f-7jqp) | A05 | Livewire temporary uploads |
| [CVE-2025-54068](https://github.com/advisories/GHSA-29cq-5w36-x7w3) | A08 | Livewire component property updates |
| [CVE-2026-81887](https://github.com/livewire/livewire/security/advisories/GHSA-g3hc-697w-wm82) | A05 | Livewire client state |
| [GHSA-mhf7-xp6r-6qrc](https://github.com/livewire/livewire/security/advisories/GHSA-mhf7-xp6r-6qrc) | A01 | Livewire action parameters |
| [GHSA-qwvp-268g-jjm8](https://github.com/advisories/GHSA-qwvp-268g-jjm8) | A01 | Validated component properties |
| [GHSA-vw9g-2c4c-g767](https://github.com/livewire/livewire/security/advisories/GHSA-vw9g-2c4c-g767) | A01 | Livewire persistent middleware |

## livewire/volt

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2025-27517](https://github.com/livewire/volt/security/advisories/GHSA-v69f-5jxm-hwvv) | A05 | Volt component requests |

## maatwebsite/excel

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-84374](https://github.com/advisories/GHSA-c7r6-vx3h-w5g2) | A01 | Excel export disk boundaries |

## monolog/monolog

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-f57v-q966-7fh6](https://github.com/advisories/GHSA-f57v-q966-7fh6) | A05 | Log notification headers |

## nesbot/carbon

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2025-22145](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-j3f9-p6hm-5w6q) | A01 | Translation file selection |
| [CVE-2026-140253](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-5m4p-gmwq-gpww) | A06 | Interval string parsing |
| [CVE-2026-141398](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-2v85-79j8-g549) | A06 | Localised date formatting |

## orchid/platform

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2020-15263](https://github.com/advisories/GHSA-589w-hccm-265x) | A05 | Inline screen attributes |
| [CVE-2023-36825](https://github.com/orchidsoftware/platform/security/advisories/GHSA-ph6g-p72v-pc3p) | A08 | Panel state restoration |
| [CVE-2024-51992](https://github.com/orchidsoftware/platform/security/advisories/GHSA-cm46-gqf4-mv4f) | A01 | Modal method permissions |

## phpoffice/phpspreadsheet

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2018-19277](https://github.com/advisories/GHSA-xcrg-29h7-h4cj) | A05 | Legacy workbook XML processing |
| [CVE-2019-12331](https://github.com/advisories/GHSA-vvwv-h69m-wg6f) | A05 | Spreadsheet entity handling |
| [CVE-2020-7776](https://github.com/advisories/GHSA-4mqv-gcr3-pff9) | A05 | Workbook HTML writer |
| [CVE-2024-45046](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-wgmf-q9vr-vww6) | A05 | Exported worksheet styles |
| [CVE-2024-45048](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-ghg6-32f9-2jp7) | A05 | Workbook encoding detection |
| [CVE-2024-45060](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-v66g-p9x6-v98p) | A02 | Public spreadsheet examples |
| [CVE-2024-45290](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-5gpr-w2p5-6m37) | A01 | XLSX drawing sources |
| [CVE-2024-45291](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-w9xv-qf98-ccq4) | A01 | Embedded images in HTML exports |
| [CVE-2024-45292](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-r8w8-74ww-j4wh) | A05 | Exported spreadsheet links |
| [CVE-2024-45293](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6hwr-6v2f-3m88) | A05 | External references in XLSX |
| [CVE-2024-47873](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-jw4x-v69f-hh5w) | A05 | Spreadsheet XML screening |
| [CVE-2024-48917](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-7cc9-j4mv-vcjp) | A05 | XLSX document parsing |
| [CVE-2024-56365](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-jmpx-686v-c3wx) | A02 | Sample downloader exposure |
| [CVE-2024-56366](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-c6fv-7vh8-2rhr) | A02 | Accounting demonstration page |
| [CVE-2024-56408](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-x88g-h956-m5xg) | A02 | Online conversion example |
| [CVE-2024-56409](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-j2xg-cjcx-4677) | A02 | Currency demonstration page |
| [CVE-2024-56410](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-wv23-996v-q229) | A05 | Workbook custom properties |
| [CVE-2024-56411](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-hwcp-2h35-p66w) | A05 | HTML document base links |
| [CVE-2024-56412](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-q9jv-mm3r-j47r) | A05 | Worksheet link filtering |
| [CVE-2025-22131](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-79xx-vf93-p7cx) | A05 | Sheet navigation labels |
| [CVE-2025-23210](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-r57h-547h-w24f) | A05 | Hyperlink scheme normalisation |
| [CVE-2025-54370](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-rx7m-68vc-ppxh) | A01 | HTML workbook resources |
| [CVE-2026-108357](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-rxj4-h86g-25gc) | A05 | XML decoding order |
| [CVE-2026-108358](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-3x94-m842-937c) | A05 | Spreadsheet character encodings |
| [CVE-2026-108359](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-j2w7-387v-m2rq) | A06 | Repeated ODS rows |
| [CVE-2026-108360](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-2phh-27fw-q4gc) | A01 | Redirects for worksheet images |
| [CVE-2026-34084](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-q4q6-r8wh-5cgh) | A01 | Workbook file selection |
| [CVE-2026-35453](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6wpp-88cp-7q68) | A05 | HTML writer text placeholders |
| [CVE-2026-40296](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-hrmw-qprp-wgmc) | A05 | Formatted cell text |
| [CVE-2026-40863](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-84wq-86v6-x5j6) | A06 | SpreadsheetML row indexing |
| [CVE-2026-40902](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-7c6m-4442-2x6m) | A06 | XLSX row dimensions |
| [CVE-2026-45034](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-87m4-826x-3crx) | A01 | Spreadsheet stream wrappers |
| [CVE-2026-59931](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6hq5-7373-42rg) | A01 | Spreadsheet web service redirects |
| [CVE-2026-59932](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-2mrg-gjxq-2gvr) | A06 | Gnumeric decompression |
| [CVE-2026-59933](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-xh5m-36r6-47m3) | A06 | XLS sector traversal |

## predis/predis

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-84372](https://github.com/predis/predis/security/advisories/GHSA-w6f5-v2h6-g786) | A05 | Redis pipeline framing |
| [GHSA-8hxw-46gv-qcm9](https://github.com/predis/predis/security/advisories/GHSA-8hxw-46gv-qcm9) | A06 | Redis monitor processing |
| [GHSA-9gpg-4h23-3w4q](https://github.com/predis/predis/security/advisories/GHSA-9gpg-4h23-3w4q) | A07 | Redis transaction recovery |
| [GHSA-v32q-pmmw-cf38](https://github.com/predis/predis/security/advisories/GHSA-v32q-pmmw-cf38) | A05 | Redis cluster writes |
| [GHSA-wv76-v8xg-gx83](https://github.com/predis/predis/security/advisories/GHSA-wv76-v8xg-gx83) | A06 | RESP3 collection decoding |

## pusher/pusher-php-server

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-7v7m-pcw5-h3cg](https://github.com/advisories/GHSA-7v7m-pcw5-h3cg) | A01 | Private broadcast channels |

## spatie/browsershot

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2020-7790](https://github.com/advisories/GHSA-rv74-mh27-4jpv) | A01 | Browser file inclusion |
| [CVE-2022-41706](https://github.com/advisories/GHSA-8c2c-jxwj-jqgf) | A01 | Browser URL protocols |
| [CVE-2022-43983](https://github.com/advisories/GHSA-82h9-v8vh-mfpq) | A05 | Browser preview content |
| [CVE-2022-43984](https://github.com/advisories/GHSA-6q49-35h6-rq2p) | A06 | Browser job inputs |
| [CVE-2024-21544](https://github.com/advisories/GHSA-g2r4-phv7-5fgv) | A01 | Local resources in rendered pages |
| [CVE-2024-21547](https://github.com/advisories/GHSA-v528-6rq9-h6gw) | A01 | Rendering directory isolation |
| [CVE-2024-21549](https://github.com/advisories/GHSA-c9f5-29f6-c35w) | A06 | Browsershot input handling |
| [CVE-2025-1022](https://github.com/advisories/GHSA-j2gw-r24m-j2qw) | A01 | Browsershot path containment |
| [CVE-2025-1026](https://github.com/advisories/GHSA-f2q5-6mx7-q9qq) | A01 | Browser access to local resources |
| [CVE-2025-3192](https://github.com/advisories/GHSA-qw64-6vcc-8ghx) | A01 | Browsershot page destinations |

## spatie/laravel-medialibrary

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-48555](https://github.com/advisories/GHSA-fggg-964j-3j7h) | A01 | Remote media imports |
| [CVE-2026-48557](https://github.com/advisories/GHSA-3ggm-c5m7-hfv5) | A05 | Media collection restrictions |
| [GHSA-3f3j-v7xc-j26j](https://github.com/spatie/laravel-medialibrary/security/advisories/GHSA-3f3j-v7xc-j26j) | A01 | Media collection file ownership |

## symfony/error-handler

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2020-5274](https://github.com/symfony/symfony/security/advisories/GHSA-m884-279h-32v2) | A05 | Exception message rendering |
| [CVE-2026-149630](https://symfony.com/cve-2026-149630) | A06 | Exception log expansion |

## symfony/http-client

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-50342](https://symfony.com/cve-2024-50342) | A01 | Private endpoint isolation |
| [CVE-2026-121971](https://github.com/symfony/symfony/security/advisories/GHSA-gq53-v8w2-gjhj) | A07 | Scoped client redirects |
| [CVE-2026-123119](https://github.com/symfony/symfony/security/advisories/GHSA-c7hm-wqwp-f9v8) | A01 | DNS cache consistency |
| [CVE-2026-133750](https://symfony.com/cve-2026-133750) | A01 | Authenticated client cache |
| [CVE-2026-133757](https://symfony.com/cve-2026-133757) | A07 | Restricted client authentication |
| [CVE-2026-133758](https://symfony.com/cve-2026-133758) | A04 | Restricted client transport defaults |
| [CVE-2026-134792](https://symfony.com/cve-2026-134792) | A02 | HTTP client proxy selection |
| [CVE-2026-149624](https://symfony.com/cve-2026-149624) | A04 | Amp connection pinning |
| [CVE-2026-149625](https://symfony.com/cve-2026-149625) | A04 | Caching client transport policy |
| [CVE-2026-149626](https://symfony.com/cve-2026-149626) | A01 | Encoded host validation |
| [CVE-2026-149631](https://symfony.com/cve-2026-149631) | A07 | Cached URL credentials |
| [CVE-2026-149634](https://symfony.com/cve-2026-149634) | A07 | Native transport proxy credentials |
| [CVE-2026-149651](https://symfony.com/cve-2026-149651) | A07 | Redirect template variables |
| [CVE-2026-149652](https://symfony.com/cve-2026-149652) | A05 | Multipart request framing |
| [CVE-2026-151737](https://symfony.com/cve-2026-151737) | A05 | HTTP adapter request boundaries |
| [CVE-2026-151740](https://symfony.com/cve-2026-151740) | A07 | Guzzle adapter credentials |
| [CVE-2026-151741](https://symfony.com/cve-2026-151741) | A04 | Guzzle adapter public key pinning |
| [CVE-2026-151745](https://symfony.com/cve-2026-151745) | A01 | Decorated client redirects |
| [CVE-2026-48736](https://symfony.com/cve-2026-48736) | A01 | IPv6 transition networks |

## symfony/http-foundation

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2012-6431](https://github.com/advisories/GHSA-83c3-qx27-2rwr) | A01 | Protected route coverage |
| [CVE-2013-4752](https://github.com/advisories/GHSA-22pv-7v9j-hqxp) | A02 | Host resolution |
| [CVE-2014-5244](https://symfony.com/cve-2014-5244) | A06 | Host field processing |
| [CVE-2014-6061](https://symfony.com/cve-2014-6061) | A05 | Authorisation header parsing |
| [CVE-2015-2309](https://symfony.com/cve-2015-2309) | A01 | Request method safety |
| [CVE-2018-11386](https://symfony.com/cve-2018-11386) | A06 | PDO session workload |
| [CVE-2018-14773](https://github.com/advisories/GHSA-8wgj-6wx8-h5hq) | A02 | Legacy forwarding fields |
| [CVE-2019-10913](https://symfony.com/cve-2019-10913) | A01 | HTTP method overrides |
| [CVE-2019-18888](https://symfony.com/cve-2019-18888) | A05 | MIME detection arguments |
| [CVE-2020-5255](https://symfony.com/cve-2020-5255) | A01 | Cached response content type |
| [CVE-2020-5274](https://github.com/symfony/symfony/security/advisories/GHSA-m884-279h-32v2) | A05 | Exception message rendering |
| [CVE-2024-50345](https://symfony.com/cve-2024-50345) | A01 | Browser URL normalisation |
| [CVE-2025-64500](https://github.com/advisories/GHSA-3rg7-wf37-54rm) | A01 | PATH_INFO authorisation |
| [CVE-2026-108082](https://symfony.com/cve-2026-108082) | A06 | Cache control header parsing |
| [CVE-2026-118514](https://symfony.com/cve-2026-118514) | A01 | HEAD access rules |
| [CVE-2026-121619](https://github.com/symfony/symfony/security/advisories/GHSA-xg2q-4rrq-657q) | A02 | Private proxy ranges |
| [CVE-2026-133748](https://symfony.com/cve-2026-133748) | A01 | Custom private subnets |
| [CVE-2026-135801](https://symfony.com/cve-2026-135801) | A01 | Edge and application path rules |
| [CVE-2026-135802](https://symfony.com/cve-2026-135802) | A02 | Request host in generated links |
| [CVE-2026-149601](https://symfony.com/cve-2026-149601) | A07 | Concurrent session invalidation |
| [CVE-2026-149602](https://symfony.com/cve-2026-149602) | A02 | Invalid forwarding metadata |
| [CVE-2026-149603](https://symfony.com/cve-2026-149603) | A05 | Multipart file identity |
| [CVE-2026-149622](https://symfony.com/cve-2026-149622) | A02 | Repeated forwarded headers |
| [CVE-2026-149628](https://symfony.com/cve-2026-149628) | A01 | Query parameter names |
| [CVE-2026-150267](https://symfony.com/cve-2026-150267) | A04 | Encrypted session persistence |
| [CVE-2026-151222](https://symfony.com/cve-2026-151222) | A01 | Query string cache keys |
| [CVE-2026-151726](https://symfony.com/cve-2026-151726) | A04 | PostgreSQL session connections |
| [CVE-2026-48736](https://symfony.com/cve-2026-48736) | A01 | IPv6 transition networks |
| [GHSA-vfm6-r2gc-pwww](https://github.com/advisories/GHSA-vfm6-r2gc-pwww) | A02 | Client IP resolution |

## symfony/http-kernel

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2014-5245](https://symfony.com/cve-2014-5245) | A01 | Direct fragment access |
| [CVE-2015-2308](https://symfony.com/cve-2015-2308) | A01 | Fragment template boundaries |
| [CVE-2015-4050](https://symfony.com/cve-2015-4050) | A01 | Fragment access permissions |
| [CVE-2019-18887](https://symfony.com/cve-2019-18887) | A08 | URI signature comparison |
| [CVE-2020-15094](https://symfony.com/cve-2020-15094) | A08 | Cached remote response state |
| [CVE-2021-41267](https://symfony.com/cve-2021-41267) | A01 | Forwarded prefixes on subrequests |
| [CVE-2022-24894](https://symfony.com/cve-2022-24894) | A01 | Cached cookies |
| [CVE-2026-123339](https://github.com/symfony/symfony/security/advisories/GHSA-wg5q-m2ww-f3c9) | A02 | Fragment request origins |
| [CVE-2026-133743](https://symfony.com/cve-2026-133743) | A02 | Forwarded fields in fragments |
| [CVE-2026-149617](https://symfony.com/cve-2026-149617) | A01 | Fragment directives in text |
| [CVE-2026-149618](https://symfony.com/cve-2026-149618) | A01 | Default cache lifetime |
| [CVE-2026-149623](https://symfony.com/cve-2026-149623) | A01 | Conditional cache freshness |
| [CVE-2026-149628](https://symfony.com/cve-2026-149628) | A01 | Query parameter names |
| [CVE-2026-149630](https://symfony.com/cve-2026-149630) | A06 | Exception log expansion |
| [CVE-2026-149636](https://symfony.com/cve-2026-149636) | A06 | Deserialisation error collection |
| [CVE-2026-149646](https://symfony.com/cve-2026-149646) | A01 | Response body storage |
| [CVE-2026-150097](https://symfony.com/cve-2026-150097) | A01 | Conditional response authorisation |
| [CVE-2026-151743](https://symfony.com/cve-2026-151743) | A01 | CDN cache targeting |
| [CVE-2026-45075](https://symfony.com/cve-2026-45075) | A01 | Controller method restrictions |

## symfony/mailer

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2026-133751](https://symfony.com/cve-2026-133751) | A04 | Required SMTP encryption |
| [CVE-2026-133755](https://symfony.com/cve-2026-133755) | A04 | SMTP replies during upgrade |
| [CVE-2026-149610](https://symfony.com/cve-2026-149610) | A05 | SMTP message boundaries |
| [CVE-2026-151733](https://symfony.com/cve-2026-151733) | A01 | Encrypted mail blind copies |
| [CVE-2026-45068](https://symfony.com/cve-2026-45068) | A05 | Sendmail recipient arguments |

## symfony/mime

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2019-18888](https://symfony.com/cve-2019-18888) | A05 | MIME detection arguments |
| [CVE-2026-149604](https://symfony.com/cve-2026-149604) | A06 | Email header encoding |
| [CVE-2026-149605](https://symfony.com/cve-2026-149605) | A06 | Display name rendering |
| [CVE-2026-149606](https://symfony.com/cve-2026-149606) | A06 | Email header whitespace |
| [CVE-2026-149607](https://symfony.com/cve-2026-149607) | A05 | Recipient domain handling |
| [CVE-2026-149608](https://symfony.com/cve-2026-149608) | A08 | DKIM body headers |
| [CVE-2026-45067](https://symfony.com/cve-2026-45067) | A05 | Message header integrity |
| [CVE-2026-45070](https://symfony.com/cve-2026-45070) | A05 | MIME parameter names |

## symfony/process

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2024-51736](https://symfony.com/cve-2024-51736) | A05 | Windows executable resolution |
| [CVE-2026-24739](https://github.com/symfony/symfony/security/advisories/GHSA-r39x-jcww-82v6) | A05 | Windows shell argument handling |

## symfony/routing

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2012-6431](https://github.com/advisories/GHSA-83c3-qx27-2rwr) | A01 | Protected route coverage |
| [CVE-2026-118516](https://symfony.com/cve-2026-118516) | A01 | Compiled host matching |
| [CVE-2026-133746](https://symfony.com/cve-2026-133746) | A02 | Generated route origins |
| [CVE-2026-133754](https://symfony.com/cve-2026-133754) | A02 | Route host placeholders |
| [CVE-2026-149619](https://symfony.com/cve-2026-149619) | A01 | Optional route segments |
| [CVE-2026-149620](https://symfony.com/cve-2026-149620) | A01 | Localised route matching |
| [CVE-2026-149621](https://symfony.com/cve-2026-149621) | A01 | Preserved query parameters |
| [CVE-2026-45065](https://symfony.com/cve-2026-45065) | A01 | Route requirement matching |
| [CVE-2026-48784](https://symfony.com/cve-2026-48784) | A02 | Generated path segments |
| [GHSA-rjpm-qmq7-q85w](https://github.com/advisories/GHSA-rjpm-qmq7-q85w) | A05 | XML route definitions |

## symfony/serializer

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2021-41270](https://symfony.com/cve-2021-41270) | A05 | CSV export formulas |
| [CVE-2026-118515](https://symfony.com/cve-2026-118515) | A05 | File object construction |
| [CVE-2026-121623](https://github.com/symfony/symfony/security/advisories/GHSA-pxj9-jh84-vhm5) | A01 | Data URI conversion |
| [CVE-2026-122053](https://github.com/symfony/symfony/security/advisories/GHSA-hqp2-7rr8-hf26) | A01 | Nested property paths |
| [CVE-2026-133752](https://symfony.com/cve-2026-133752) | A01 | Polymorphic ignored fields |
| [CVE-2026-133761](https://symfony.com/cve-2026-133761) | A06 | Nested CSV headings |
| [CVE-2026-149609](https://symfony.com/cve-2026-149609) | A06 | Overlapping CSV columns |
| [CVE-2026-149611](https://symfony.com/cve-2026-149611) | A05 | XML document type handling |
| [CVE-2026-149613](https://symfony.com/cve-2026-149613) | A05 | Request object conversion |
| [CVE-2026-149614](https://symfony.com/cve-2026-149614) | A06 | Conversion error handling |
| [CVE-2026-149615](https://symfony.com/cve-2026-149615) | A01 | Interface serialisation groups |
| [CVE-2026-149636](https://symfony.com/cve-2026-149636) | A06 | Deserialisation error collection |
| [CVE-2026-151725](https://symfony.com/cve-2026-151725) | A06 | Nested union conversion |
| [GHSA-j68w-pg49-f6vx](https://github.com/advisories/GHSA-j68w-pg49-f6vx) | A05 | External references in XML input |

## symfony/yaml

| Reference | Area | Verification focus |
| --- | --- | --- |
| [CVE-2013-1348](https://github.com/advisories/GHSA-2r5h-6r7v-5m7c) | A05 | YAML evaluation settings |
| [CVE-2013-1397](https://github.com/advisories/GHSA-7w53-hfpw-rg3g) | A08 | YAML object construction |
| [CVE-2026-109413](https://symfony.com/cve-2026-109413) | A06 | Inline YAML depth |
| [CVE-2026-123792](https://github.com/symfony/symfony/security/advisories/GHSA-hwfg-qwvh-2wfx) | A06 | YAML document processing |
| [CVE-2026-45133](https://symfony.com/cve-2026-45133) | A06 | Nested YAML blocks |
| [CVE-2026-45304](https://symfony.com/cve-2026-45304) | A06 | YAML collection expansion |
| [CVE-2026-45305](https://symfony.com/cve-2026-45305) | A06 | YAML preprocessing |

## yajra/laravel-datatables-oracle

| Reference | Area | Verification focus |
| --- | --- | --- |
| [GHSA-gqm7-fq99-9hmm](https://github.com/yajra/laravel-datatables/security/advisories/GHSA-gqm7-fq99-9hmm) | A05 | DataTables null ordering |
| [GHSA-qrxh-g29w-pchr](https://github.com/yajra/laravel-datatables/security/advisories/GHSA-qrxh-g29w-pchr) | A01 | DataTables relationship searches |
