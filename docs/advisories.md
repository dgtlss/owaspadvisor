# Advisory catalogue

Bundled guidance 1.2.3 covers 395 checklists across 53 Composer packages. A shared advisory appears under each relevant package. The links open the original notices.

Run `php artisan owasp:advisories <ID>` for the evidence checklist or `php artisan owasp:advisories --package=laravel/framework` to browse one package. See [reviewing advisories](assessments.md#remediation-and-warden) for filters and optional Warden linking. Catalogue entries alone do not indicate exposure.

Snapshot collected 2026-12-29 UTC. GitHub reviewed all mapped packages for 264 checklists. Other entries include notices from recognised maintainers. The verification focus and [ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release) mappings are Advisor's own.

## backpack/crud

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2018-20962 | [GitHub-reviewed](https://github.com/advisories/GHSA-6gfm-gpr3-8wh9) | A05 | V1.2 | CRUD output encoding |
| CVE-2022-31114 | [GitHub-reviewed](https://github.com/advisories/GHSA-m8xx-3x29-84h8) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-m8xx-3x29-84h8) | A05 | V1.2 | Admin panel rendering |
| CVE-2026-54175 | [GitHub-reviewed](https://github.com/advisories/GHSA-xpv2-hrfc-hw62) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-xpv2-hrfc-hw62) | A07 | V6.3 | Password change permissions |
| CVE-2026-54176 | [GitHub-reviewed](https://github.com/advisories/GHSA-9fw9-8c49-qch8) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-9fw9-8c49-qch8) | A07 | V6.3 | Account email changes |
| CVE-2026-54177 | [GitHub-reviewed](https://github.com/advisories/GHSA-8q2w-pv9p-mjvc) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8q2w-pv9p-mjvc) | A05 | V5.2 | Public file extensions |
| CVE-2026-54178 | [GitHub-reviewed](https://github.com/advisories/GHSA-8xjm-wqrp-2f25) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8xjm-wqrp-2f25) | A01 | V5.3 | Upload removal permissions |
| CVE-2026-54179 | [GitHub-reviewed](https://github.com/advisories/GHSA-8hw4-7qjr-3wxg) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-8hw4-7qjr-3wxg) | A05 | V5.2 | Inline image validation |
| CVE-2026-54180 | [GitHub-reviewed](https://github.com/advisories/GHSA-vgmv-8xjc-6rch) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-vgmv-8xjc-6rch) | A01 | V8.2 | Panel record scopes |
| CVE-2026-54181 | [GitHub-reviewed](https://github.com/advisories/GHSA-mmg4-322v-6jvc) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-mmg4-322v-6jvc) | A05 | V1.2 | CRUD colour values |
| CVE-2026-54182 | [GitHub-reviewed](https://github.com/advisories/GHSA-mrc5-3mm3-45c5) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-mrc5-3mm3-45c5) | A05 | V1.2 | Statistics collection commands |
| CVE-2026-57570 | [GitHub-reviewed](https://github.com/advisories/GHSA-42vx-43vc-x6pr) · [Maintainer published](https://github.com/Laravel-Backpack/CRUD/security/advisories/GHSA-42vx-43vc-x6pr) | A01 | V8.2 | Related record reassignment |

## dedoc/scramble

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-44262 | [GitHub-reviewed](https://github.com/advisories/GHSA-4rm2-28vj-fj39) · [Maintainer published](https://github.com/dedoc/scramble/security/advisories/GHSA-4rm2-28vj-fj39) | A05 | V1.3 | API documentation validation rules |

## doctrine/dbal

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2021-43608 | [GitHub-reviewed](https://github.com/advisories/GHSA-r7cj-8hjg-x622) · [Maintainer published](https://github.com/doctrine/dbal/security/advisories/GHSA-r7cj-8hjg-x622) | A05 | V1.2 | Query limit construction |
| GHSA-76w8-mqx4-wjrf | [GitHub-reviewed](https://github.com/advisories/GHSA-76w8-mqx4-wjrf) | A05 | V1.2 | Database query construction |

## dompdf/dompdf

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2010-4879 | [GitHub-reviewed](https://github.com/advisories/GHSA-48r9-4v93-x4wh) | A05 | V1.3 | Legacy PDF entry point |
| CVE-2014-2383 | [GitHub-reviewed](https://github.com/advisories/GHSA-qr6q-w4gj-3865) | A01 | V5.3 | PDF source file access |
| CVE-2014-5011 | [GitHub-reviewed](https://github.com/advisories/GHSA-jwf8-mjj8-r8hq) | A01 | V14.2 | Rendered document disclosure |
| CVE-2014-5012 | [GitHub-reviewed](https://github.com/advisories/GHSA-q83c-64c9-c42m) | A06 | V2.4 | Legacy PDF rendering |
| CVE-2014-5013 | [GitHub-reviewed](https://github.com/advisories/GHSA-jjwj-w3gc-gcw4) | A05 | V1.3 | Legacy PDF execution settings |
| CVE-2021-3838 | [GitHub-reviewed](https://github.com/advisories/GHSA-577p-7j7h-2jgf) | A08 | V1.5 | PDF resource decoding |
| CVE-2021-3902 | [GitHub-reviewed](https://github.com/advisories/GHSA-3vjh-xrhf-v9xh) | A05 | V1.5 | XML resources in PDFs |
| CVE-2022-0085 | [GitHub-reviewed](https://github.com/advisories/GHSA-pf6p-25r2-fx45) | A01 | V1.3 | PDF network access |
| CVE-2022-2400 | [GitHub-reviewed](https://github.com/advisories/GHSA-5qj8-6xxj-hp9h) | A01 | V5.3 | Legacy PDF root checks |
| CVE-2022-28368 | [GitHub-reviewed](https://github.com/advisories/GHSA-x752-qjv4-c4hc) | A05 | V1.3 | Remote font processing |
| CVE-2022-41343 | [GitHub-reviewed](https://github.com/advisories/GHSA-6x28-7h8c-chx4) | A01 | V5.3 | Document resource inclusion |
| CVE-2023-23924 | [GitHub-reviewed](https://github.com/advisories/GHSA-3cw5-7cxw-v5qg) | A01 | V1.3 | SVG resource protocols |
| CVE-2023-24813 | [GitHub-reviewed](https://github.com/advisories/GHSA-56gj-mvh6-rp75) | A01 | V1.3 | Nested SVG resource destinations |
| CVE-2023-50262 | [GitHub-reviewed](https://github.com/advisories/GHSA-3qx2-6f78-w2j2) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-3qx2-6f78-w2j2) | A06 | V2.4 | Nested SVG rendering |
| CVE-2026-55554 | [GitHub-reviewed](https://github.com/advisories/GHSA-wvh6-f5jh-8gw4) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-wvh6-f5jh-8gw4) | A01 | V5.3 | Renderer root isolation |
| CVE-2026-55555 | [GitHub-reviewed](https://github.com/advisories/GHSA-7x2p-4jvh-6384) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-7x2p-4jvh-6384) | A01 | V5.3 | Font resource privacy |
| CVE-2026-56722 | [GitHub-reviewed](https://github.com/advisories/GHSA-cx96-42px-69fm) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-cx96-42px-69fm) | A01 | V5.3 | Inline SVG file references |
| CVE-2026-59941 | [GitHub-reviewed](https://github.com/advisories/GHSA-8hg6-c449-896m) | A06 | V2.4 | Declared bitmap dimensions |
| CVE-2026-59942 | [GitHub-reviewed](https://github.com/advisories/GHSA-f5gf-2cj8-52g2) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-f5gf-2cj8-52g2) | A06 | V2.4 | Bitmap allocation limits |
| CVE-2026-59943 | [GitHub-reviewed](https://github.com/advisories/GHSA-j8qw-6jw8-r297) · [Maintainer published](https://github.com/dompdf/dompdf/security/advisories/GHSA-j8qw-6jw8-r297) | A01 | V5.3 | Embedded SVG file privacy |

## facade/ignition

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2020-13909 | [GitHub-reviewed](https://github.com/advisories/GHSA-m5v7-pr32-mjx2) | A02 | V13.4 | Ignition solution execution |
| CVE-2021-3129 | [GitHub-reviewed](https://github.com/advisories/GHSA-4qwp-7c67-jmcc) | A02 | V13.4 | Ignition diagnostic actions |
| CVE-2021-43996 | [GitHub-reviewed](https://github.com/advisories/GHSA-vhrp-8qx4-vr6c) | A02 | V13.4 | Ignition route permissions |

## filament/actions

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-51758 | [GitHub-reviewed](https://github.com/advisories/GHSA-4hxw-gc2q-f6f3) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-4hxw-gc2q-f6f3) | A01 | V5.3 | Export download privacy |
| CVE-2026-48067 | [GitHub-reviewed](https://github.com/advisories/GHSA-7q3w-xqjw-g3cr) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-7q3w-xqjw-g3cr) | A01 | V8.2 | Record association scopes |
| GHSA-48v4-qfrc-cp5m | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-48v4-qfrc-cp5m) | A01 | V15.3 | Disabled action fields |
| GHSA-fmr3-x9wj-2j25 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-fmr3-x9wj-2j25) | A05 | V1.2 | Generated spreadsheet exports |
| GHSA-hg8c-74fp-56wv | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-hg8c-74fp-56wv) | A01 | V8.2 | Record creation relationships |
| GHSA-qv43-q4qj-j3gv | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | V15.3 | Relationship pivot privacy |
| GHSA-qvqf-qc49-v7f8 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | V8.2 | Mounted action permissions |
| GHSA-vj32-9gpc-86v6 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-vj32-9gpc-86v6) | A01 | V8.2 | Import and rich editor file permissions |

## filament/filament

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2025-67507 | [GitHub-reviewed](https://github.com/advisories/GHSA-pvcv-q3q7-266g) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-pvcv-q3q7-266g) | A07 | V6.5 | Simultaneous recovery attempts |
| CVE-2026-104181 | [GitHub-reviewed](https://github.com/advisories/GHSA-7m6h-rg42-m449) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-7m6h-rg42-m449) | A07 | V6.5 | Panel factor management |
| CVE-2026-48166 | [GitHub-reviewed](https://github.com/advisories/GHSA-5w46-g9pq-wh6f) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-5w46-g9pq-wh6f) | A07 | V6.3 | Panel account privacy |
| CVE-2026-48500 | [GitHub-reviewed](https://github.com/advisories/GHSA-44wp-g8f4-f4v5) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-44wp-g8f4-f4v5) | A05 | V5.2 | Panel authentication uploads |
| CVE-2026-48505 | [GitHub-reviewed](https://github.com/advisories/GHSA-mc5j-f6wx-h9qh) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-mc5j-f6wx-h9qh) | A07 | V6.5 | Recovery code consumption |
| CVE-2026-77567 | [GitHub-reviewed](https://github.com/advisories/GHSA-52xp-w8hr-xv3c) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-52xp-w8hr-xv3c) | A07 | V6.5 | Recovery fallback enforcement |
| CVE-2026-84306 | [GitHub-reviewed](https://github.com/advisories/GHSA-r3j6-gpjw-qfjr) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-r3j6-gpjw-qfjr) | A07 | V6.5 | Authenticator code freshness |
| CVE-2026-84307 | [GitHub-reviewed](https://github.com/advisories/GHSA-xwpv-pqxp-5v36) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-xwpv-pqxp-5v36) | A07 | V6.3 | Panel login responses |
| GHSA-55rq-957v-cqc2 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-55rq-957v-cqc2) | A07 | V6.3 | Login input errors |
| GHSA-6p72-cx74-63f5 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-6p72-cx74-63f5) | A01 | V8.2 | Open pages after scope changes |
| GHSA-9f9v-vm6w-3wx6 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-9f9v-vm6w-3wx6) | A05 | V1.2 | Tenant name tooltips |
| GHSA-f8rw-5vfc-g5x5 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-f8rw-5vfc-g5x5) | A07 | V6.3 | Queued email verification |
| GHSA-gp6w-mvvj-9vxp | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-gp6w-mvvj-9vxp) | A01 | V8.2 | Bundled panel requests |
| GHSA-jpwg-8rw9-v3jj | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-jpwg-8rw9-v3jj) | A07 | V6.5 | Multi-panel email verification |

## filament/forms

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-55409 | [GitHub-reviewed](https://github.com/advisories/GHSA-m9cv-24rx-8mv7) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-m9cv-24rx-8mv7) | A05 | V1.2 | Disabled rich text fields |
| GHSA-3mm4-j4v5-px8p | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-3mm4-j4v5-px8p) | A05 | V1.2 | Mention attribute rendering |
| GHSA-8hcq-43rx-v5pv | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-8hcq-43rx-v5pv) | A01 | V8.2 | Panel form validation methods |
| GHSA-9g92-9qj5-cqjc | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-9g92-9qj5-cqjc) | A05 | V1.2 | Custom block previews |
| GHSA-h942-2fcp-6xcf | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-h942-2fcp-6xcf) | A01 | V8.2 | Rich text attachment privacy |
| GHSA-j9c5-cjrv-grm4 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-j9c5-cjrv-grm4) | A05 | V1.2 | Rich text editor input |
| GHSA-p7xm-2qqv-j6pp | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-p7xm-2qqv-j6pp) | A06 | V2.2 | Repeater item keys |
| GHSA-q2ph-j76w-c7qx | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-q2ph-j76w-c7qx) | A05 | V5.2 | Uploaded file previews |
| GHSA-qv43-q4qj-j3gv | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | V15.3 | Relationship pivot privacy |
| GHSA-qvqf-qc49-v7f8 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | V8.2 | Mounted action permissions |
| GHSA-vj32-9gpc-86v6 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-vj32-9gpc-86v6) | A01 | V8.2 | Import and rich editor file permissions |

## filament/infolists

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-47186 | [GitHub-reviewed](https://github.com/advisories/GHSA-9h9q-qhxg-89xr) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-9h9q-qhxg-89xr) | A05 | V1.2 | Colour columns and entries |
| CVE-2026-48167 | [GitHub-reviewed](https://github.com/advisories/GHSA-3fc8-8hp6-6jr4) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-3fc8-8hp6-6jr4) | A05 | V1.2 | Image columns and entries |
| GHSA-qvqf-qc49-v7f8 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | V8.2 | Mounted action permissions |

## filament/notifications

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-qx7h-xx2w-hx75 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qx7h-xx2w-hx75) | A06 | V2.4 | Notification message processing |

## filament/support

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-fr8x-76r5-v8vj | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-fr8x-76r5-v8vj) | A05 | V1.2 | Palette style rendering |

## filament/tables

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-47186 | [GitHub-reviewed](https://github.com/advisories/GHSA-9h9q-qhxg-89xr) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-9h9q-qhxg-89xr) | A05 | V1.2 | Colour columns and entries |
| CVE-2026-33080 | [GitHub-reviewed](https://github.com/advisories/GHSA-vv3x-j2x5-36jc) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-vv3x-j2x5-36jc) | A05 | V1.2 | Range and value summaries |
| CVE-2026-48067 | [GitHub-reviewed](https://github.com/advisories/GHSA-7q3w-xqjw-g3cr) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-7q3w-xqjw-g3cr) | A01 | V8.2 | Record association scopes |
| CVE-2026-48167 | [GitHub-reviewed](https://github.com/advisories/GHSA-3fc8-8hp6-6jr4) · [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-3fc8-8hp6-6jr4) | A05 | V1.2 | Image columns and entries |
| GHSA-qv43-q4qj-j3gv | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qv43-q4qj-j3gv) | A01 | V15.3 | Relationship pivot privacy |
| GHSA-qvqf-qc49-v7f8 | [Maintainer published](https://github.com/filamentphp/filament/security/advisories/GHSA-qvqf-qc49-v7f8) | A01 | V8.2 | Mounted action permissions |

## firebase/php-jwt

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2021-46743 | [GitHub-reviewed](https://github.com/advisories/GHSA-8xf4-w7qw-pjjw) | A04 | V11.2 | JWT algorithm selection |
| CVE-2025-45769 | [GitHub-reviewed](https://github.com/advisories/GHSA-2x45-7fc3-mxwq) | A04 | V11.2 | JWT key strength |
| GHSA-h533-5v22-8vcp | [GitHub-reviewed](https://github.com/advisories/GHSA-h533-5v22-8vcp) | A04 | V11.2 | Legacy JWT verification |

## guzzlehttp/guzzle

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2016-5385 | [GitHub-reviewed](https://github.com/advisories/GHSA-m6ch-gg5f-wxx3) | A02 | V13.2 | Server request proxy variables |
| CVE-2022-29248 | [GitHub-reviewed](https://github.com/advisories/GHSA-cwmx-hcrq-mhc3) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-cwmx-hcrq-mhc3) | A07 | V3.3 | Cross-domain cookie isolation |
| CVE-2022-31042 | [GitHub-reviewed](https://github.com/advisories/GHSA-f2wf-25xc-69c9) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-f2wf-25xc-69c9) | A07 | V3.3 | Cookie forwarding on redirects |
| CVE-2022-31043 | [GitHub-reviewed](https://github.com/advisories/GHSA-w248-ffj2-4v5q) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-w248-ffj2-4v5q) | A07 | V14.2 | Redirect transport security |
| CVE-2022-31090 | [GitHub-reviewed](https://github.com/advisories/GHSA-25mq-v84q-4j7r) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-25mq-v84q-4j7r) | A07 | V14.2 | cURL authentication settings |
| CVE-2022-31091 | [GitHub-reviewed](https://github.com/advisories/GHSA-q559-8m2m-g699) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-q559-8m2m-g699) | A07 | V14.2 | Redirect port changes |
| CVE-2026-55568 | [GitHub-reviewed](https://github.com/advisories/GHSA-wpwq-4j6v-78m3) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-wpwq-4j6v-78m3) | A04 | V12.1 | HTTPS proxy negotiation |
| CVE-2026-55767 | [GitHub-reviewed](https://github.com/advisories/GHSA-cwxw-98qj-8qjx) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-cwxw-98qj-8qjx) | A07 | V3.3 | Empty domain labels |
| CVE-2026-59883 | [GitHub-reviewed](https://github.com/advisories/GHSA-g446-98w2-8p5w) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-g446-98w2-8p5w) | A07 | V3.3 | IP address cookie scope |
| CVE-2026-67339 | [GitHub-reviewed](https://github.com/advisories/GHSA-94pj-82f3-465w) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-94pj-82f3-465w) | A07 | V14.2 | Proxy authorisation headers |
| CVE-2026-67353 | [GitHub-reviewed](https://github.com/advisories/GHSA-f283-ghqc-fg79) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-f283-ghqc-fg79) | A06 | V2.4 | Response cookie storage |
| CVE-2026-67354 | [GitHub-reviewed](https://github.com/advisories/GHSA-h95v-h523-3mw8) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-h95v-h523-3mw8) | A07 | V14.2 | Redirect referrer privacy |
| CVE-2026-67355 | [GitHub-reviewed](https://github.com/advisories/GHSA-wm3w-8rrp-j577) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-wm3w-8rrp-j577) | A07 | V3.3 | Host-only cookie persistence |
| CVE-2026-69245 | [GitHub-reviewed](https://github.com/advisories/GHSA-f7vp-7xgx-4w4r) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-f7vp-7xgx-4w4r) | A07 | V3.3 | Normalised cookie domain scope |
| CVE-2026-69246 | [GitHub-reviewed](https://github.com/advisories/GHSA-v5mv-p594-2x33) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-v5mv-p594-2x33) | A01 | V1.3 | Hostname canonicalisation |
| GHSA-2g6w-c7gx-fxj8 | [GitHub-reviewed](https://github.com/advisories/GHSA-2g6w-c7gx-fxj8) · [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-2g6w-c7gx-fxj8) | A01 | V1.3 | URI round trips |
| GHSA-fhrc-5gm6-wm85 | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-fhrc-5gm6-wm85) | A07 | V14.2 | Tunnel credential isolation |
| GHSA-gqx6-m769-3x35 | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-gqx6-m769-3x35) | A07 | V14.2 | Request target fragments |
| GHSA-hpvq-6rrx-pc47 | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-hpvq-6rrx-pc47) | A01 | V1.3 | Bracketed endpoint validation |
| GHSA-jxpx-53gf-mvvw | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-jxpx-53gf-mvvw) | A02 | V13.2 | CLI worker proxy settings |
| GHSA-q8h8-pjjq-cq2h | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-q8h8-pjjq-cq2h) | A02 | V13.2 | Outbound proxy configuration |
| GHSA-q8xj-qg45-4pvq | [Maintainer published](https://github.com/guzzle/guzzle/security/advisories/GHSA-q8xj-qg45-4pvq) | A05 | V4.2 | Response header parsing |

## guzzlehttp/psr7

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2022-24775 | [GitHub-reviewed](https://github.com/advisories/GHSA-q7rv-6hp3-vh96) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-q7rv-6hp3-vh96) | A05 | V4.2 | HTTP field parsing |
| CVE-2023-29197 | [GitHub-reviewed](https://github.com/advisories/GHSA-wxmh-65f7-jcvw) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-wxmh-65f7-jcvw) | A05 | V4.2 | PSR-7 header validation |
| CVE-2026-48998 | [GitHub-reviewed](https://github.com/advisories/GHSA-34xg-wgjx-8xph) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-34xg-wgjx-8xph) | A01 | V1.3 | URI authority parsing |
| CVE-2026-49214 | [GitHub-reviewed](https://github.com/advisories/GHSA-hq7v-mx3g-29hw) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-hq7v-mx3g-29hw) | A05 | V4.2 | URI host serialisation |
| CVE-2026-55766 | [GitHub-reviewed](https://github.com/advisories/GHSA-vm85-hxw5-5432) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-vm85-hxw5-5432) | A05 | V4.2 | HTTP start lines |
| CVE-2026-59882 | [GitHub-reviewed](https://github.com/advisories/GHSA-c2w2-prh8-qm98) · [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-c2w2-prh8-qm98) | A01 | V1.3 | PSR-7 host syntax |
| GHSA-jwvc-hj95-82hh | [Maintainer published](https://github.com/guzzle/psr7/security/advisories/GHSA-jwvc-hj95-82hh) | A01 | V1.3 | PSR-7 bracketed hosts |

## laravel/ai

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-5f33-rwrf-x7hf | [Maintainer published](https://github.com/laravel/ai/security/advisories/GHSA-5f33-rwrf-x7hf) | A06 | V2.4 | AI attachment downloads |
| GHSA-6qhr-3g93-pxhw | [Maintainer published](https://github.com/laravel/ai/security/advisories/GHSA-6qhr-3g93-pxhw) | A01 | V1.3 | AI file retrieval |

## laravel/boost

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-wfwj-59cq-jf3f | [Maintainer published](https://github.com/laravel/boost/security/advisories/GHSA-wfwj-59cq-jf3f) | A01 | V8.2 | Boost database permissions |

## laravel/cashier

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-86h9-vm62-7h7r | [Maintainer published](https://github.com/laravel/cashier-stripe/security/advisories/GHSA-86h9-vm62-7h7r) | A01 | V1.2 | Cashier return destinations |

## laravel/fortify

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2022-25838 | [GitHub-reviewed](https://github.com/advisories/GHSA-6w4v-qr4m-97gg) | A07 | V6.5 | Fortify second factor enforcement |

## laravel/framework

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2017-14775 | [GitHub-reviewed](https://github.com/advisories/GHSA-c2v7-j5gq-wcq4) | A07 | V6.3 | Remember-me token comparison |
| CVE-2017-9303 | [GitHub-reviewed](https://github.com/advisories/GHSA-rc8x-jrrc-frfv) | A02 | V1.2 | Password reset destination |
| CVE-2018-15133 | [GitHub-reviewed](https://github.com/advisories/GHSA-qvqm-h22r-4cp9) | A08 | V1.5 | Encrypted request state |
| CVE-2019-9081 | [GitHub-reviewed](https://github.com/advisories/GHSA-pfg4-p438-p874) | A08 | V1.5 | Serialised framework state |
| CVE-2020-19316 | [GitHub-reviewed](https://github.com/advisories/GHSA-w2pm-r78h-4m7v) | A05 | V1.2 | Framework command arguments |
| CVE-2020-24941 | [GitHub-reviewed](https://github.com/advisories/GHSA-w68r-5p45-5rqp) | A01 | V15.3 | Guarded JSON attributes |
| CVE-2021-21263 | [GitHub-reviewed](https://github.com/advisories/GHSA-3p32-j457-pg5x) | A05 | V1.2 | Legacy query bindings |
| CVE-2021-43808 | [GitHub-reviewed](https://github.com/advisories/GHSA-66hf-2p6w-jqfw) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-66hf-2p6w-jqfw) | A05 | V1.2 | Blade output encoding |
| CVE-2024-13918 | [GitHub-reviewed](https://github.com/advisories/GHSA-546h-56qp-8jmw) | A02 | V13.4 | Request values on error pages |
| CVE-2024-13919 | [GitHub-reviewed](https://github.com/advisories/GHSA-83wp-f5c3-hqqr) | A02 | V13.4 | Route values on error pages |
| CVE-2024-52301 | [GitHub-reviewed](https://github.com/advisories/GHSA-gv7v-rgg6-548h) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-gv7v-rgg6-548h) | A02 | V13.1 | Application environment selection |
| CVE-2025-27515 | [GitHub-reviewed](https://github.com/advisories/GHSA-78fx-h6xr-vch4) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-78fx-h6xr-vch4) | A05 | V5.2 | File validation on intake |
| CVE-2026-102279 | [GitHub-reviewed](https://github.com/advisories/GHSA-jh5r-qr3c-85q8) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-jh5r-qr3c-85q8) | A02 | V13.4 | Diagnostic page information |
| CVE-2026-114508 | [GitHub-reviewed](https://github.com/advisories/GHSA-5wcm-3v2w-8362) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-5wcm-3v2w-8362) | A01 | V8.2 | Relationship mutation permissions |
| CVE-2026-114509 | [GitHub-reviewed](https://github.com/advisories/GHSA-f9x3-7vq9-cph6) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-f9x3-7vq9-cph6) | A07 | V6.3 | API token guard |
| CVE-2026-128083 | [GitHub-reviewed](https://github.com/advisories/GHSA-63hm-g96r-2m2q) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-63hm-g96r-2m2q) | A05 | V1.2 | Concurrent task output |
| CVE-2026-142610 | [GitHub-reviewed](https://github.com/advisories/GHSA-c25c-x5r7-2v5m) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-c25c-x5r7-2v5m) | A06 | V2.4 | Numeric field validation |
| CVE-2026-142611 | [GitHub-reviewed](https://github.com/advisories/GHSA-cq3g-fj94-c8p3) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-cq3g-fj94-c8p3) | A06 | V2.2 | Blank array keys |
| CVE-2026-142612 | [GitHub-reviewed](https://github.com/advisories/GHSA-8h64-cpq2-9h2g) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-8h64-cpq2-9h2g) | A06 | V2.4 | JSON request processing |
| CVE-2026-142622 | [GitHub-reviewed](https://github.com/advisories/GHSA-ww2c-pqp9-rvrq) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-ww2c-pqp9-rvrq) | A07 | V14.2 | Broadcasting authorisation responses |
| CVE-2026-142623 | [GitHub-reviewed](https://github.com/advisories/GHSA-cgwv-q695-mj8g) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-cgwv-q695-mj8g) | A06 | V2.4 | JSON schema reference depth |
| CVE-2026-142624 | [GitHub-reviewed](https://github.com/advisories/GHSA-f3ph-5p6j-34xr) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-f3ph-5p6j-34xr) | A06 | V2.2 | Optional nested input |
| CVE-2026-142625 | [GitHub-reviewed](https://github.com/advisories/GHSA-cvfq-f547-rv2g) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-cvfq-f547-rv2g) | A06 | V2.4 | Email domain validation |
| CVE-2026-142626 | [GitHub-reviewed](https://github.com/advisories/GHSA-5xc4-gpwg-p8wq) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-5xc4-gpwg-p8wq) | A05 | V1.2 | Cached Markdown views |
| CVE-2026-142634 | [GitHub-reviewed](https://github.com/advisories/GHSA-6pxv-c29g-cc5h) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-6pxv-c29g-cc5h) | A01 | V15.3 | Eloquent attribute normalisation |
| CVE-2026-142635 | [GitHub-reviewed](https://github.com/advisories/GHSA-559m-v249-7qw2) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-559m-v249-7qw2) | A02 | V4.1 | Forge and Vapor proxy detection |
| CVE-2026-142636 | [GitHub-reviewed](https://github.com/advisories/GHSA-vfxr-r8f8-gfmp) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-vfxr-r8f8-gfmp) | A07 | V6.3 | Sanctum identity in eager loading |
| CVE-2026-142637 | [GitHub-reviewed](https://github.com/advisories/GHSA-ch34-gjmh-c4hp) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-ch34-gjmh-c4hp) | A05 | V1.2 | Database validation predicates |
| CVE-2026-142638 | [GitHub-reviewed](https://github.com/advisories/GHSA-9966-43cq-4mpr) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-9966-43cq-4mpr) | A05 | V1.2 | Dynamic Blade bindings |
| CVE-2026-142641 | [GitHub-reviewed](https://github.com/advisories/GHSA-hxc4-wvjf-r59p) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-hxc4-wvjf-r59p) | A05 | V5.2 | File and form field collisions |
| CVE-2026-142642 | [GitHub-reviewed](https://github.com/advisories/GHSA-hv67-wfqj-w9xv) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-hv67-wfqj-w9xv) | A05 | V1.2 | Stringable Blade attributes |
| CVE-2026-142643 | [GitHub-reviewed](https://github.com/advisories/GHSA-wwq3-m3j5-wv66) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-wwq3-m3j5-wv66) | A06 | V2.2 | Database existence checks |
| CVE-2026-142644 | [GitHub-reviewed](https://github.com/advisories/GHSA-h84h-g58v-xg2h) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-h84h-g58v-xg2h) | A06 | V2.4 | Decimal validation |
| CVE-2026-142645 | [GitHub-reviewed](https://github.com/advisories/GHSA-v5ch-g375-82r6) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-v5ch-g375-82r6) | A08 | V9.1 | Temporary link expiry |
| CVE-2026-142647 | [GitHub-reviewed](https://github.com/advisories/GHSA-6rv8-qj5v-p8ch) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-6rv8-qj5v-p8ch) | A08 | V9.1 | Signed links with numeric keys |
| CVE-2026-142648 | [GitHub-reviewed](https://github.com/advisories/GHSA-gvpq-g4gw-8p4x) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-gvpq-g4gw-8p4x) | A08 | V9.1 | Signed storage operations |
| CVE-2026-142649 | [GitHub-reviewed](https://github.com/advisories/GHSA-h2hg-mfj4-rg7q) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-h2hg-mfj4-rg7q) | A06 | V2.2 | Enumerated field types |
| CVE-2026-142650 | [GitHub-reviewed](https://github.com/advisories/GHSA-hmj2-jgmw-v4m4) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-hmj2-jgmw-v4m4) | A05 | V1.2 | PostgreSQL query grammar |
| CVE-2026-48019 | [GitHub-reviewed](https://github.com/advisories/GHSA-5vg9-5847-vvmq) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-5vg9-5847-vvmq) | A05 | V1.3 | Email rule boundaries |
| CVE-2026-48041 | [GitHub-reviewed](https://github.com/advisories/GHSA-crmm-hgp2-wgrp) · [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-crmm-hgp2-wgrp) | A08 | V9.1 | Signed route paths |
| GHSA-44pg-c29v-hp6r | [GitHub-reviewed](https://github.com/advisories/GHSA-44pg-c29v-hp6r) | A01 | V15.3 | Guarded model properties |
| GHSA-4829-mfp9-g3rr | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-4829-mfp9-g3rr) | A05 | V1.2 | Eloquent relationship operators |
| GHSA-4mg9-vhxq-vm7j | [GitHub-reviewed](https://github.com/advisories/GHSA-4mg9-vhxq-vm7j) · [GitHub-reviewed](https://github.com/advisories/GHSA-wq8p-mqvg-2p5h) | A05 | V1.2 | SQL Server pagination |
| GHSA-584h-q53v-xhgf | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-584h-q53v-xhgf) | A02 | V4.1 | Trusted proxy handling and generated recovery links |
| GHSA-58jq-583v-r2jw | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-58jq-583v-r2jw) | A05 | V1.2 | Markdown mail attributes |
| GHSA-6jvx-8ch9-j2jr | [GitHub-reviewed](https://github.com/advisories/GHSA-6jvx-8ch9-j2jr) | A08 | V1.5 | Cookie serialisation |
| GHSA-7852-w36x-6mf6 | [GitHub-reviewed](https://github.com/advisories/GHSA-7852-w36x-6mf6) | A04 | V11.2 | Encryption failure handling |
| GHSA-95r9-r7qm-3h5q | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-95r9-r7qm-3h5q) | A06 | V2.4 | Wildcard validation messages |
| GHSA-c7rh-m4h3-jw44 | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-c7rh-m4h3-jw44) | A06 | V2.2 | Distinct values under Unicode keys |
| GHSA-fm9p-5jp3-v552 | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-fm9p-5jp3-v552) | A01 | V1.2 | Same-origin redirects |
| GHSA-ghf7-h74p-xxrm | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-ghf7-h74p-xxrm) | A05 | V1.2 | Vite asset attributes |
| GHSA-hr84-34m6-4g4j | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-hr84-34m6-4g4j) | A02 | V4.1 | Client address attribution |
| GHSA-jrc9-gpx2-4p3r | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-jrc9-gpx2-4p3r) | A06 | V2.4 | Collection uniqueness checks |
| GHSA-mgcq-m6gm-6rf9 | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-mgcq-m6gm-6rf9) | A02 | V1.2 | Forwarded prefixes on recovery links |
| GHSA-p62r-7637-3wwc | [GitHub-reviewed](https://github.com/advisories/GHSA-p62r-7637-3wwc) | A07 | V3.3 | Authentication cookie integrity |
| GHSA-qm5c-m76r-2hfr | [GitHub-reviewed](https://github.com/advisories/GHSA-qm5c-m76r-2hfr) | A08 | V1.5 | Cookie-backed sessions |
| GHSA-rj3w-99gc-8j58 | [GitHub-reviewed](https://github.com/advisories/GHSA-rj3w-99gc-8j58) | A01 | V15.3 | Legacy bulk assignment |
| GHSA-vr95-p7q6-8m9q | [GitHub-reviewed](https://github.com/advisories/GHSA-vr95-p7q6-8m9q) | A05 | V1.2 | Blade view interpolation |
| GHSA-w89r-9vfr-qfrm | [Maintainer published](https://github.com/laravel/framework/security/advisories/GHSA-w89r-9vfr-qfrm) | A06 | V2.2 | Unnamed collection fields |
| GHSA-x7p5-p2c9-phvg | [GitHub-reviewed](https://github.com/advisories/GHSA-x7p5-p2c9-phvg) · [GitHub-reviewed](https://github.com/advisories/GHSA-jwvj-pwww-3mj5) | A05 | V1.2 | Query builder binding order |

## laravel/mcp

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-m25c-38v7-94p8 | [Maintainer published](https://github.com/laravel/mcp/security/advisories/GHSA-m25c-38v7-94p8) | A01 | V1.3 | MCP identity discovery |
| GHSA-mx2h-h55v-pm44 | [Maintainer published](https://github.com/laravel/mcp/security/advisories/GHSA-mx2h-h55v-pm44) | A01 | V1.2 | MCP OAuth callback destinations |
| GHSA-xm6v-m5jf-fqcc | [Maintainer published](https://github.com/laravel/mcp/security/advisories/GHSA-xm6v-m5jf-fqcc) | A01 | V1.3 | Remote MCP redirects |

## laravel/octane

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-396r-7jjx-8459 | [Maintainer published](https://github.com/laravel/octane/security/advisories/GHSA-396r-7jjx-8459) | A05 | V1.2 | Octane worker shutdown |
| GHSA-g244-w449-jcx7 | [Maintainer published](https://github.com/laravel/octane/security/advisories/GHSA-g244-w449-jcx7) | A01 | V5.3 | Octane static file handler |
| GHSA-gvp9-g499-rw9p | [Maintainer published](https://github.com/laravel/octane/security/advisories/GHSA-gvp9-g499-rw9p) | A01 | V5.3 | Octane directory isolation |
| GHSA-jvh6-jxf4-w87j | [Maintainer published](https://github.com/laravel/octane/security/advisories/GHSA-jvh6-jxf4-w87j) | A02 | V4.1 | Swoole request metadata |

## laravel/passport

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-39976 | [GitHub-reviewed](https://github.com/advisories/GHSA-349c-2h2f-mxf6) · [Maintainer published](https://github.com/laravel/passport/security/advisories/GHSA-349c-2h2f-mxf6) | A07 | V6.3 | Passport machine credentials |

## laravel/pulse

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-55661 | [GitHub-reviewed](https://github.com/advisories/GHSA-8vwh-pr89-4mw2) · [Maintainer published](https://github.com/laravel/pulse/security/advisories/GHSA-8vwh-pr89-4mw2) | A01 | V8.2 | Pulse query methods |
| GHSA-4gv4-gq23-v77p | [Maintainer published](https://github.com/laravel/pulse/security/advisories/GHSA-4gv4-gq23-v77p) | A01 | V8.2 | Pulse dashboard middleware |

## laravel/reverb

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-50347 | [GitHub-reviewed](https://github.com/advisories/GHSA-pfrr-xvrf-pxjx) · [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-pfrr-xvrf-pxjx) | A08 | V9.1 | Broadcast API authentication |
| CVE-2026-23524 | [GitHub-reviewed](https://github.com/advisories/GHSA-m27r-m6rx-mhm4) · [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-m27r-m6rx-mhm4) | A08 | V1.5 | Redis scaling messages |
| GHSA-7h55-x58f-7jm7 | [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-7h55-x58f-7jm7) | A10 | V16.5 | Reverb cross-node event handling |
| GHSA-86r2-wh6c-62v8 | [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-86r2-wh6c-62v8) | A06 | V2.4 | Reverb channel subscriptions |
| GHSA-j4w9-pvrg-rwjp | [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-j4w9-pvrg-rwjp) | A08 | V9.1 | Broadcast API signature freshness |
| GHSA-jg2j-vmc9-5m2p | [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-jg2j-vmc9-5m2p) | A06 | V2.4 | Reverb connection capacity |
| GHSA-qg34-wrrv-xfp2 | [Maintainer published](https://github.com/laravel/reverb/security/advisories/GHSA-qg34-wrrv-xfp2) | A01 | V8.2 | Reverb client events |

## laravel/socialite

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-7fjv-25q9-2w88 | [GitHub-reviewed](https://github.com/advisories/GHSA-7fjv-25q9-2w88) | A07 | V10.2 | Socialite callback state |
| GHSA-h97c-qp24-439v | [GitHub-reviewed](https://github.com/advisories/GHSA-h97c-qp24-439v) | A07 | V10.2 | Socialite state generation |

## laravel/valet

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-r2xh-3574-hpqv | [Maintainer published](https://github.com/laravel/valet/security/advisories/GHSA-r2xh-3574-hpqv) | A01 | V5.3 | Valet development document root |

## lcobucci/jwt

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2021-41106 | [GitHub-reviewed](https://github.com/advisories/GHSA-7322-jrq4-x5hf) · [Maintainer published](https://github.com/lcobucci/jwt/security/advisories/GHSA-7322-jrq4-x5hf) | A04 | V11.2 | File-backed HMAC keys |
| GHSA-g3gx-p6xp-9gxq | [Maintainer published](https://github.com/lcobucci/jwt/security/advisories/GHSA-g3gx-p6xp-9gxq) | A04 | V11.2 | ECDSA verification errors |

## league/commonmark

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2018-20583 | [GitHub-reviewed](https://github.com/advisories/GHSA-qx76-c53f-5c7q) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-rfj4-8hcc-qvwm) | A05 | V1.2 | Link scheme controls |
| CVE-2019-10010 | [GitHub-reviewed](https://github.com/advisories/GHSA-3v43-877x-qgmq) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-3v43-877x-qgmq) | A05 | V1.2 | Markdown entity encoding |
| CVE-2025-46734 | [GitHub-reviewed](https://github.com/advisories/GHSA-3527-qv2q-pfvx) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-3527-qv2q-pfvx) | A05 | V1.2 | Markdown attribute extension |
| CVE-2026-30838 | [GitHub-reviewed](https://github.com/advisories/GHSA-4v6x-c7xx-hw9f) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-4v6x-c7xx-hw9f) | A05 | V1.2 | Raw tag filtering |
| CVE-2026-33347 | [GitHub-reviewed](https://github.com/advisories/GHSA-hh8v-hgvp-g3f5) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-hh8v-hgvp-g3f5) | A01 | V1.3 | Markdown embed destinations |
| CVE-2026-71478 | [GitHub-reviewed](https://github.com/advisories/GHSA-29pj-957v-52mc) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-29pj-957v-52mc) | A05 | V1.2 | Embedded Markdown links |
| CVE-2026-71488 | [GitHub-reviewed](https://github.com/advisories/GHSA-2q4p-g7hv-5rgv) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-2q4p-g7hv-5rgv) | A06 | V2.4 | Markdown parser workload |
| CVE-2026-86428 | [GitHub-reviewed](https://github.com/advisories/GHSA-8rr7-cvq3-gmfh) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-8rr7-cvq3-gmfh) | A06 | V2.4 | Markdown attribute counts |
| GHSA-3q6v-r5mr-hxv8 | [GitHub-reviewed](https://github.com/advisories/GHSA-3q6v-r5mr-hxv8) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-3q6v-r5mr-hxv8) | A06 | V2.4 | Markdown table detection |
| GHSA-8q9g-2c37-97xp | [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-8q9g-2c37-97xp) | A06 | V2.4 | Markdown attribute lists |
| GHSA-97jj-33gv-5xf9 | [GitHub-reviewed](https://github.com/advisories/GHSA-97jj-33gv-5xf9) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-97jj-33gv-5xf9) | A05 | V1.2 | Raw HTML suppression |
| GHSA-c2pc-g5qf-rfrf | [GitHub-reviewed](https://github.com/advisories/GHSA-c2pc-g5qf-rfrf) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-c2pc-g5qf-rfrf) | A06 | V2.4 | Markdown complexity |
| GHSA-f8fg-pg57-v4j8 | [GitHub-reviewed](https://github.com/advisories/GHSA-f8fg-pg57-v4j8) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-f8fg-pg57-v4j8) | A05 | V1.2 | Markdown event attributes |
| GHSA-g2gp-3wwq-f4ph | [GitHub-reviewed](https://github.com/advisories/GHSA-g2gp-3wwq-f4ph) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-g2gp-3wwq-f4ph) | A06 | V2.4 | Adjacent inline attributes |
| GHSA-h4px-59g8-q37c | [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-h4px-59g8-q37c) | A06 | V2.4 | Markdown delimiter limits |
| GHSA-j8pm-gj4c-rq4x | [GitHub-reviewed](https://github.com/advisories/GHSA-j8pm-gj4c-rq4x) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-j8pm-gj4c-rq4x) | A06 | V2.4 | Fences and reference links |
| GHSA-jfm3-95jq-q3rf | [GitHub-reviewed](https://github.com/advisories/GHSA-jfm3-95jq-q3rf) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jfm3-95jq-q3rf) | A06 | V2.4 | Footnote definitions |
| GHSA-jj45-w5cj-2hc8 | [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jj45-w5cj-2hc8) | A06 | V2.4 | Markdown expression processing |
| GHSA-jjv6-8j6v-6j52 | [GitHub-reviewed](https://github.com/advisories/GHSA-jjv6-8j6v-6j52) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-jjv6-8j6v-6j52) | A06 | V2.4 | Typography and attribute extensions |
| GHSA-mh25-x5hq-wrqp | [GitHub-reviewed](https://github.com/advisories/GHSA-mh25-x5hq-wrqp) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-mh25-x5hq-wrqp) | A06 | V2.4 | Heading identifier generation |
| GHSA-mj63-m3rc-8ppr | [GitHub-reviewed](https://github.com/advisories/GHSA-mj63-m3rc-8ppr) · [Maintainer published](https://github.com/thephpleague/commonmark/security/advisories/GHSA-mj63-m3rc-8ppr) | A06 | V2.4 | Markdown XML output |

## league/flysystem

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2021-32708 | [GitHub-reviewed](https://github.com/advisories/GHSA-9f46-5r25-5wfm) · [Maintainer published](https://github.com/thephpleague/flysystem/security/advisories/GHSA-9f46-5r25-5wfm) | A01 | V5.3 | Concurrent file writes |
| CVE-2026-102601 | [GitHub-reviewed](https://github.com/advisories/GHSA-cxf4-7mrp-vvpr) · [Maintainer published](https://github.com/thephpleague/flysystem/security/advisories/GHSA-cxf4-7mrp-vvpr) | A01 | V5.3 | Flysystem path normalisation |

## league/oauth2-server

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2023-37260 | [GitHub-reviewed](https://github.com/advisories/GHSA-wj7q-gjg8-3cpm) | A02 | V13.4 | OAuth key handling in exceptions |

## livewire/livewire

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-21504 | [GitHub-reviewed](https://github.com/advisories/GHSA-389c-cf87-qmwj) | A05 | V1.2 | Livewire output encoding |
| CVE-2024-47823 | [GitHub-reviewed](https://github.com/advisories/GHSA-f3cx-396f-7jqp) · [Maintainer published](https://github.com/livewire/livewire/security/advisories/GHSA-f3cx-396f-7jqp) | A05 | V5.2 | Livewire temporary uploads |
| CVE-2025-54068 | [GitHub-reviewed](https://github.com/advisories/GHSA-29cq-5w36-x7w3) · [Maintainer published](https://github.com/livewire/livewire/security/advisories/GHSA-29cq-5w36-x7w3) | A08 | V1.5 | Livewire component property updates |
| CVE-2026-81887 | [GitHub-reviewed](https://github.com/advisories/GHSA-g3hc-697w-wm82) · [Maintainer published](https://github.com/livewire/livewire/security/advisories/GHSA-g3hc-697w-wm82) | A05 | V1.2 | Livewire client state |
| GHSA-mhf7-xp6r-6qrc | [GitHub-reviewed](https://github.com/advisories/GHSA-mhf7-xp6r-6qrc) · [Maintainer published](https://github.com/livewire/livewire/security/advisories/GHSA-mhf7-xp6r-6qrc) | A01 | V8.2 | Livewire action parameters |
| GHSA-qwvp-268g-jjm8 | [GitHub-reviewed](https://github.com/advisories/GHSA-qwvp-268g-jjm8) | A01 | V15.3 | Validated component properties |
| GHSA-vw9g-2c4c-g767 | [Maintainer published](https://github.com/livewire/livewire/security/advisories/GHSA-vw9g-2c4c-g767) | A01 | V8.2 | Livewire persistent middleware |

## livewire/volt

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2025-27517 | [GitHub-reviewed](https://github.com/advisories/GHSA-v69f-5jxm-hwvv) · [Maintainer published](https://github.com/livewire/volt/security/advisories/GHSA-v69f-5jxm-hwvv) | A05 | V1.3 | Volt component requests |

## maatwebsite/excel

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-84374 | [GitHub-reviewed](https://github.com/advisories/GHSA-c7r6-vx3h-w5g2) | A01 | V5.3 | Excel export disk boundaries |

## monolog/monolog

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-f57v-q966-7fh6 | [GitHub-reviewed](https://github.com/advisories/GHSA-f57v-q966-7fh6) | A05 | V1.3 | Log notification headers |

## nesbot/carbon

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2025-22145 | [GitHub-reviewed](https://github.com/advisories/GHSA-j3f9-p6hm-5w6q) · [Maintainer published](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-j3f9-p6hm-5w6q) | A01 | V5.3 | Translation file selection |
| CVE-2026-140253 | [GitHub-reviewed](https://github.com/advisories/GHSA-5m4p-gmwq-gpww) · [Maintainer published](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-5m4p-gmwq-gpww) | A06 | V2.4 | Interval string parsing |
| CVE-2026-141398 | [GitHub-reviewed](https://github.com/advisories/GHSA-2v85-79j8-g549) · [Maintainer published](https://github.com/CarbonPHP/carbon/security/advisories/GHSA-2v85-79j8-g549) | A06 | V2.4 | Localised date formatting |

## orchid/platform

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2020-15263 | [GitHub-reviewed](https://github.com/advisories/GHSA-589w-hccm-265x) · [Maintainer published](https://github.com/orchidsoftware/platform/security/advisories/GHSA-589w-hccm-265x) | A05 | V1.2 | Inline screen attributes |
| CVE-2023-36825 | [GitHub-reviewed](https://github.com/advisories/GHSA-ph6g-p72v-pc3p) · [Maintainer published](https://github.com/orchidsoftware/platform/security/advisories/GHSA-ph6g-p72v-pc3p) | A08 | V1.5 | Panel state restoration |
| CVE-2024-51992 | [GitHub-reviewed](https://github.com/advisories/GHSA-cm46-gqf4-mv4f) · [Maintainer published](https://github.com/orchidsoftware/platform/security/advisories/GHSA-cm46-gqf4-mv4f) | A01 | V8.2 | Modal method permissions |

## phpoffice/phpspreadsheet

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2018-19277 | [GitHub-reviewed](https://github.com/advisories/GHSA-xcrg-29h7-h4cj) | A05 | V1.5 | Legacy workbook XML processing |
| CVE-2019-12331 | [GitHub-reviewed](https://github.com/advisories/GHSA-vvwv-h69m-wg6f) | A05 | V1.5 | Spreadsheet entity handling |
| CVE-2020-7776 | [GitHub-reviewed](https://github.com/advisories/GHSA-4mqv-gcr3-pff9) | A05 | V1.2 | Workbook HTML writer |
| CVE-2024-45046 | [GitHub-reviewed](https://github.com/advisories/GHSA-wgmf-q9vr-vww6) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-wgmf-q9vr-vww6) | A05 | V1.2 | Exported worksheet styles |
| CVE-2024-45048 | [GitHub-reviewed](https://github.com/advisories/GHSA-ghg6-32f9-2jp7) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-ghg6-32f9-2jp7) | A05 | V1.5 | Workbook encoding detection |
| CVE-2024-45060 | [GitHub-reviewed](https://github.com/advisories/GHSA-v66g-p9x6-v98p) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-v66g-p9x6-v98p) | A02 | V13.4 | Public spreadsheet examples |
| CVE-2024-45290 | [GitHub-reviewed](https://github.com/advisories/GHSA-5gpr-w2p5-6m37) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-5gpr-w2p5-6m37) | A01 | V5.3 | XLSX drawing sources |
| CVE-2024-45291 | [GitHub-reviewed](https://github.com/advisories/GHSA-w9xv-qf98-ccq4) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-w9xv-qf98-ccq4) | A01 | V5.3 | Embedded images in HTML exports |
| CVE-2024-45292 | [GitHub-reviewed](https://github.com/advisories/GHSA-r8w8-74ww-j4wh) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-r8w8-74ww-j4wh) | A05 | V1.2 | Exported spreadsheet links |
| CVE-2024-45293 | [GitHub-reviewed](https://github.com/advisories/GHSA-6hwr-6v2f-3m88) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6hwr-6v2f-3m88) | A05 | V1.5 | External references in XLSX |
| CVE-2024-47873 | [GitHub-reviewed](https://github.com/advisories/GHSA-jw4x-v69f-hh5w) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-jw4x-v69f-hh5w) | A05 | V1.5 | Spreadsheet XML screening |
| CVE-2024-48917 | [GitHub-reviewed](https://github.com/advisories/GHSA-7cc9-j4mv-vcjp) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-7cc9-j4mv-vcjp) | A05 | V1.5 | XLSX document parsing |
| CVE-2024-56365 | [GitHub-reviewed](https://github.com/advisories/GHSA-jmpx-686v-c3wx) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-jmpx-686v-c3wx) | A02 | V13.4 | Sample downloader exposure |
| CVE-2024-56366 | [GitHub-reviewed](https://github.com/advisories/GHSA-c6fv-7vh8-2rhr) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-c6fv-7vh8-2rhr) | A02 | V13.4 | Accounting demonstration page |
| CVE-2024-56408 | [GitHub-reviewed](https://github.com/advisories/GHSA-x88g-h956-m5xg) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-x88g-h956-m5xg) | A02 | V13.4 | Online conversion example |
| CVE-2024-56409 | [GitHub-reviewed](https://github.com/advisories/GHSA-j2xg-cjcx-4677) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-j2xg-cjcx-4677) | A02 | V13.4 | Currency demonstration page |
| CVE-2024-56410 | [GitHub-reviewed](https://github.com/advisories/GHSA-wv23-996v-q229) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-wv23-996v-q229) | A05 | V1.2 | Workbook custom properties |
| CVE-2024-56411 | [GitHub-reviewed](https://github.com/advisories/GHSA-hwcp-2h35-p66w) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-hwcp-2h35-p66w) | A05 | V1.2 | HTML document base links |
| CVE-2024-56412 | [GitHub-reviewed](https://github.com/advisories/GHSA-q9jv-mm3r-j47r) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-q9jv-mm3r-j47r) | A05 | V1.2 | Worksheet link filtering |
| CVE-2025-22131 | [GitHub-reviewed](https://github.com/advisories/GHSA-79xx-vf93-p7cx) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-79xx-vf93-p7cx) | A05 | V1.2 | Sheet navigation labels |
| CVE-2025-23210 | [GitHub-reviewed](https://github.com/advisories/GHSA-r57h-547h-w24f) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-r57h-547h-w24f) | A05 | V1.2 | Hyperlink scheme normalisation |
| CVE-2025-54370 | [GitHub-reviewed](https://github.com/advisories/GHSA-rx7m-68vc-ppxh) | A01 | V1.3 | HTML workbook resources |
| CVE-2026-108357 | [GitHub-reviewed](https://github.com/advisories/GHSA-rxj4-h86g-25gc) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-rxj4-h86g-25gc) | A05 | V1.5 | XML decoding order |
| CVE-2026-108358 | [GitHub-reviewed](https://github.com/advisories/GHSA-3x94-m842-937c) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-3x94-m842-937c) | A05 | V1.5 | Spreadsheet character encodings |
| CVE-2026-108359 | [GitHub-reviewed](https://github.com/advisories/GHSA-j2w7-387v-m2rq) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-j2w7-387v-m2rq) | A06 | V2.4 | Repeated ODS rows |
| CVE-2026-108360 | [GitHub-reviewed](https://github.com/advisories/GHSA-2phh-27fw-q4gc) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-2phh-27fw-q4gc) | A01 | V1.3 | Redirects for worksheet images |
| CVE-2026-34084 | [GitHub-reviewed](https://github.com/advisories/GHSA-q4q6-r8wh-5cgh) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-q4q6-r8wh-5cgh) | A01 | V5.3 | Workbook file selection |
| CVE-2026-35453 | [GitHub-reviewed](https://github.com/advisories/GHSA-6wpp-88cp-7q68) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6wpp-88cp-7q68) | A05 | V1.2 | HTML writer text placeholders |
| CVE-2026-40296 | [GitHub-reviewed](https://github.com/advisories/GHSA-hrmw-qprp-wgmc) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-hrmw-qprp-wgmc) | A05 | V1.2 | Formatted cell text |
| CVE-2026-40863 | [GitHub-reviewed](https://github.com/advisories/GHSA-84wq-86v6-x5j6) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-84wq-86v6-x5j6) | A06 | V2.4 | SpreadsheetML row indexing |
| CVE-2026-40902 | [GitHub-reviewed](https://github.com/advisories/GHSA-7c6m-4442-2x6m) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-7c6m-4442-2x6m) | A06 | V2.4 | XLSX row dimensions |
| CVE-2026-45034 | [GitHub-reviewed](https://github.com/advisories/GHSA-87m4-826x-3crx) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-87m4-826x-3crx) | A01 | V5.3 | Spreadsheet stream wrappers |
| CVE-2026-59931 | [GitHub-reviewed](https://github.com/advisories/GHSA-6hq5-7373-42rg) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-6hq5-7373-42rg) | A01 | V1.3 | Spreadsheet web service redirects |
| CVE-2026-59932 | [GitHub-reviewed](https://github.com/advisories/GHSA-2mrg-gjxq-2gvr) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-2mrg-gjxq-2gvr) | A06 | V2.4 | Gnumeric decompression |
| CVE-2026-59933 | [GitHub-reviewed](https://github.com/advisories/GHSA-xh5m-36r6-47m3) · [Maintainer published](https://github.com/PHPOffice/PhpSpreadsheet/security/advisories/GHSA-xh5m-36r6-47m3) | A06 | V2.4 | XLS sector traversal |

## predis/predis

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-84372 | [GitHub-reviewed](https://github.com/advisories/GHSA-w6f5-v2h6-g786) · [Maintainer published](https://github.com/predis/predis/security/advisories/GHSA-w6f5-v2h6-g786) | A05 | V4.2 | Redis pipeline framing |
| GHSA-8hxw-46gv-qcm9 | [Maintainer published](https://github.com/predis/predis/security/advisories/GHSA-8hxw-46gv-qcm9) | A06 | V2.4 | Redis monitor processing |
| GHSA-9gpg-4h23-3w4q | [Maintainer published](https://github.com/predis/predis/security/advisories/GHSA-9gpg-4h23-3w4q) | A07 | V15.4 | Redis transaction recovery |
| GHSA-v32q-pmmw-cf38 | [Maintainer published](https://github.com/predis/predis/security/advisories/GHSA-v32q-pmmw-cf38) | A05 | V4.2 | Redis cluster writes |
| GHSA-wv76-v8xg-gx83 | [Maintainer published](https://github.com/predis/predis/security/advisories/GHSA-wv76-v8xg-gx83) | A06 | V2.4 | RESP3 collection decoding |

## pusher/pusher-php-server

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-7v7m-pcw5-h3cg | [GitHub-reviewed](https://github.com/advisories/GHSA-7v7m-pcw5-h3cg) | A01 | V8.2 | Private broadcast channels |

## spatie/browsershot

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2020-7790 | [GitHub-reviewed](https://github.com/advisories/GHSA-rv74-mh27-4jpv) | A01 | V5.3 | Browser file inclusion |
| CVE-2022-41706 | [GitHub-reviewed](https://github.com/advisories/GHSA-8c2c-jxwj-jqgf) | A01 | V1.3 | Browser URL protocols |
| CVE-2022-43983 | [GitHub-reviewed](https://github.com/advisories/GHSA-82h9-v8vh-mfpq) | A05 | V1.2 | Browser preview content |
| CVE-2022-43984 | [GitHub-reviewed](https://github.com/advisories/GHSA-6q49-35h6-rq2p) | A06 | V2.2 | Browser job inputs |
| CVE-2024-21544 | [GitHub-reviewed](https://github.com/advisories/GHSA-g2r4-phv7-5fgv) | A01 | V5.3 | Local resources in rendered pages |
| CVE-2024-21547 | [GitHub-reviewed](https://github.com/advisories/GHSA-v528-6rq9-h6gw) | A01 | V5.3 | Rendering directory isolation |
| CVE-2024-21549 | [GitHub-reviewed](https://github.com/advisories/GHSA-c9f5-29f6-c35w) | A06 | V2.2 | Browsershot input handling |
| CVE-2025-1022 | [GitHub-reviewed](https://github.com/advisories/GHSA-j2gw-r24m-j2qw) | A01 | V5.3 | Browsershot path containment |
| CVE-2025-1026 | [GitHub-reviewed](https://github.com/advisories/GHSA-f2q5-6mx7-q9qq) | A01 | V5.3 | Browser access to local resources |
| CVE-2025-3192 | [GitHub-reviewed](https://github.com/advisories/GHSA-qw64-6vcc-8ghx) | A01 | V1.3 | Browsershot page destinations |

## spatie/laravel-medialibrary

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-48555 | [GitHub-reviewed](https://github.com/advisories/GHSA-fggg-964j-3j7h) | A01 | V1.3 | Remote media imports |
| CVE-2026-48557 | [GitHub-reviewed](https://github.com/advisories/GHSA-3ggm-c5m7-hfv5) | A05 | V5.2 | Media collection restrictions |
| GHSA-3f3j-v7xc-j26j | [Maintainer published](https://github.com/spatie/laravel-medialibrary/security/advisories/GHSA-3f3j-v7xc-j26j) | A01 | V5.3 | Media collection file ownership |

## symfony/error-handler

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2020-5274 | [GitHub-reviewed](https://github.com/advisories/GHSA-m884-279h-32v2) | A05 | V1.2 | Exception message rendering |
| CVE-2026-149630 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2hvp-j574-xwc3) | A06 | V2.4 | Exception log expansion |

## symfony/http-client

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-50342 | [GitHub-reviewed](https://github.com/advisories/GHSA-9c3x-r3wp-mgxm) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-9c3x-r3wp-mgxm) | A01 | V1.3 | Private endpoint isolation |
| CVE-2026-121971 | [GitHub-reviewed](https://github.com/advisories/GHSA-gq53-v8w2-gjhj) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-gq53-v8w2-gjhj) | A07 | V14.2 | Scoped client redirects |
| CVE-2026-123119 | [GitHub-reviewed](https://github.com/advisories/GHSA-c7hm-wqwp-f9v8) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-c7hm-wqwp-f9v8) | A01 | V1.3 | DNS cache consistency |
| CVE-2026-133750 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-28vh-p99h-pqc7) | A01 | V14.2 | Authenticated client cache |
| CVE-2026-133757 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-v6qm-94rx-6x93) | A07 | V14.2 | Restricted client authentication |
| CVE-2026-133758 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-p5hc-hv32-fgxg) | A04 | V12.1 | Restricted client transport defaults |
| CVE-2026-134792 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-cjfx-x9pc-q4rx) | A02 | V13.2 | HTTP client proxy selection |
| CVE-2026-149624 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-p9mv-78vr-v3jr) | A04 | V12.1 | Amp connection pinning |
| CVE-2026-149625 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-xc9h-wwjv-jx7h) | A04 | V12.1 | Caching client transport policy |
| CVE-2026-149626 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-8296-97m6-gqqc) | A01 | V1.3 | Encoded host validation |
| CVE-2026-149631 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-32fj-ccr4-5cr5) | A07 | V14.2 | Cached URL credentials |
| CVE-2026-149634 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-w9c6-8q2g-w5gf) | A07 | V14.2 | Native transport proxy credentials |
| CVE-2026-149651 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-46qj-p6p5-c885) | A07 | V14.2 | Redirect template variables |
| CVE-2026-149652 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4wr7-7c99-53j2) | A05 | V4.2 | Multipart request framing |
| CVE-2026-151737 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-vj34-22pj-qq55) | A05 | V4.2 | HTTP adapter request boundaries |
| CVE-2026-151740 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-84f2-c4r8-p375) | A07 | V14.2 | Guzzle adapter credentials |
| CVE-2026-151741 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-jh7w-pg3x-rc9v) | A04 | V12.1 | Guzzle adapter public key pinning |
| CVE-2026-151745 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-7886-37hr-73rr) | A01 | V1.3 | Decorated client redirects |
| CVE-2026-48736 | [GitHub-reviewed](https://github.com/advisories/GHSA-38cx-cq6f-5755) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-38cx-cq6f-5755) | A01 | V1.3 | IPv6 transition networks |

## symfony/http-foundation

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2012-6431 | [GitHub-reviewed](https://github.com/advisories/GHSA-83c3-qx27-2rwr) | A01 | V8.2 | Protected route coverage |
| CVE-2013-4752 | [GitHub-reviewed](https://github.com/advisories/GHSA-22pv-7v9j-hqxp) | A02 | V1.2 | Host resolution |
| CVE-2014-5244 | [GitHub-reviewed](https://github.com/advisories/GHSA-v77v-x634-9m56) | A06 | V2.4 | Host field processing |
| CVE-2014-6061 | [GitHub-reviewed](https://github.com/advisories/GHSA-h7v2-2qwg-h829) | A05 | V4.2 | Authorisation header parsing |
| CVE-2015-2309 | [GitHub-reviewed](https://github.com/advisories/GHSA-p684-f7fh-jv2j) | A01 | V4.1 | Request method safety |
| CVE-2018-11386 | [GitHub-reviewed](https://github.com/advisories/GHSA-r2rq-3h56-fqm4) | A06 | V2.4 | PDO session workload |
| CVE-2018-14773 | [GitHub-reviewed](https://github.com/advisories/GHSA-8wgj-6wx8-h5hq) | A02 | V4.1 | Legacy forwarding fields |
| CVE-2019-10913 | [GitHub-reviewed](https://github.com/advisories/GHSA-x92h-wmg2-6hp7) | A01 | V4.1 | HTTP method overrides |
| CVE-2019-18888 | [GitHub-reviewed](https://github.com/advisories/GHSA-xhh6-956q-4q69) | A05 | V1.2 | MIME detection arguments |
| CVE-2020-5255 | [GitHub-reviewed](https://github.com/advisories/GHSA-mcx4-f5f5-4859) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-mcx4-f5f5-4859) | A01 | V14.2 | Cached response content type |
| CVE-2020-5274 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-m884-279h-32v2) | A05 | V1.2 | Exception message rendering |
| CVE-2024-50345 | [GitHub-reviewed](https://github.com/advisories/GHSA-mrqx-rp3w-jpjp) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-mrqx-rp3w-jpjp) | A01 | V1.2 | Browser URL normalisation |
| CVE-2025-64500 | [GitHub-reviewed](https://github.com/advisories/GHSA-3rg7-wf37-54rm) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-3rg7-wf37-54rm) | A01 | V4.1 | PATH_INFO authorisation |
| CVE-2026-108082 | [GitHub-reviewed](https://github.com/advisories/GHSA-r925-mgvr-h9cc) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-r925-mgvr-h9cc) | A06 | V2.4 | Cache control header parsing |
| CVE-2026-118514 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-jrf8-gvm4-7cgh) | A01 | V8.2 | HEAD access rules |
| CVE-2026-121619 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-xg2q-4rrq-657q) | A02 | V4.1 | Private proxy ranges |
| CVE-2026-133748 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4q4p-2q78-phfx) | A01 | V1.3 | Custom private subnets |
| CVE-2026-135801 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-3h27-hjv7-fqjx) | A01 | V4.1 | Edge and application path rules |
| CVE-2026-135802 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-5mx8-mwrp-5693) | A02 | V1.2 | Request host in generated links |
| CVE-2026-149601 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-x5cx-7px6-whv4) | A07 | V15.4 | Concurrent session invalidation |
| CVE-2026-149602 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-m4pr-6pc7-mv3m) | A02 | V4.1 | Invalid forwarding metadata |
| CVE-2026-149603 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-6gx6-v73q-47p5) | A05 | V5.2 | Multipart file identity |
| CVE-2026-149622 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-qv5c-256r-43qx) | A02 | V4.1 | Repeated forwarded headers |
| CVE-2026-149628 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-37r6-p6wq-5762) | A01 | V14.2 | Query parameter names |
| CVE-2026-150267 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-x8q7-mw72-xcc7) | A04 | V11.2 | Encrypted session persistence |
| CVE-2026-151222 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-f6gg-v967-vm35) | A01 | V14.2 | Query string cache keys |
| CVE-2026-151726 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-h97q-4pp5-xh9v) | A04 | V12.1 | PostgreSQL session connections |
| CVE-2026-48736 | [GitHub-reviewed](https://github.com/advisories/GHSA-38cx-cq6f-5755) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-38cx-cq6f-5755) | A01 | V1.3 | IPv6 transition networks |
| GHSA-vfm6-r2gc-pwww | [GitHub-reviewed](https://github.com/advisories/GHSA-vfm6-r2gc-pwww) | A02 | V4.1 | Client IP resolution |

## symfony/http-kernel

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2014-5245 | [GitHub-reviewed](https://github.com/advisories/GHSA-wvjv-p5rr-mmqm) | A01 | V8.2 | Direct fragment access |
| CVE-2015-2308 | [GitHub-reviewed](https://github.com/advisories/GHSA-5c58-w9xc-qcj9) | A01 | V8.2 | Fragment template boundaries |
| CVE-2015-4050 | [GitHub-reviewed](https://github.com/advisories/GHSA-qmqw-mpqp-mr54) | A01 | V8.2 | Fragment access permissions |
| CVE-2019-18887 | [GitHub-reviewed](https://github.com/advisories/GHSA-q8hg-pf8v-cxrv) | A08 | V9.1 | URI signature comparison |
| CVE-2020-15094 | [GitHub-reviewed](https://github.com/advisories/GHSA-754h-5r27-7x3r) | A08 | V1.5 | Cached remote response state |
| CVE-2021-41267 | [GitHub-reviewed](https://github.com/advisories/GHSA-q3j3-w37x-hq2q) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-q3j3-w37x-hq2q) | A01 | V14.2 | Forwarded prefixes on subrequests |
| CVE-2022-24894 | [GitHub-reviewed](https://github.com/advisories/GHSA-h7vf-5wrv-9fhv) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-h7vf-5wrv-9fhv) | A01 | V14.2 | Cached cookies |
| CVE-2026-123339 | [GitHub-reviewed](https://github.com/advisories/GHSA-wg5q-m2ww-f3c9) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-wg5q-m2ww-f3c9) | A02 | V1.2 | Fragment request origins |
| CVE-2026-133743 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-8cww-v5fg-2mf9) | A02 | V4.1 | Forwarded fields in fragments |
| CVE-2026-149617 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-f86g-j348-2m4q) | A01 | V8.2 | Fragment directives in text |
| CVE-2026-149618 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-83g4-qcjw-vqpp) | A01 | V14.2 | Default cache lifetime |
| CVE-2026-149623 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-5r3j-4v8m-2cj3) | A01 | V14.2 | Conditional cache freshness |
| CVE-2026-149628 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-37r6-p6wq-5762) | A01 | V14.2 | Query parameter names |
| CVE-2026-149630 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2hvp-j574-xwc3) | A06 | V2.4 | Exception log expansion |
| CVE-2026-149636 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2563-v3g9-73rj) | A06 | V2.4 | Deserialisation error collection |
| CVE-2026-149646 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4hr6-6q26-j77q) | A01 | V14.2 | Response body storage |
| CVE-2026-150097 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-vcxm-79rx-h3w3) | A01 | V14.2 | Conditional response authorisation |
| CVE-2026-151743 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-vj7g-jh3g-vg7m) | A01 | V14.2 | CDN cache targeting |
| CVE-2026-45075 | [GitHub-reviewed](https://github.com/advisories/GHSA-6439-2f28-8p8q) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-6439-2f28-8p8q) | A01 | V8.2 | Controller method restrictions |

## symfony/mailer

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2026-133751 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-rxvg-83cq-mxm7) | A04 | V12.1 | Required SMTP encryption |
| CVE-2026-133755 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-c6x5-258c-g3f5) | A04 | V12.1 | SMTP replies during upgrade |
| CVE-2026-149610 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2784-qcgm-6hwq) | A05 | V1.3 | SMTP message boundaries |
| CVE-2026-151733 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-rpwr-p5vx-g652) | A01 | V14.2 | Encrypted mail blind copies |
| CVE-2026-45068 | [GitHub-reviewed](https://github.com/advisories/GHSA-xx3c-qf5g-hc39) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-xx3c-qf5g-hc39) | A05 | V1.2 | Sendmail recipient arguments |

## symfony/mime

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2019-18888 | [GitHub-reviewed](https://github.com/advisories/GHSA-xhh6-956q-4q69) | A05 | V1.2 | MIME detection arguments |
| CVE-2026-149604 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-ccrv-mvvc-r998) | A06 | V2.4 | Email header encoding |
| CVE-2026-149605 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4wh3-jg2c-wgp3) | A06 | V2.4 | Display name rendering |
| CVE-2026-149606 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-6g86-9gc6-82p4) | A06 | V2.4 | Email header whitespace |
| CVE-2026-149607 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-hf6m-5222-9hwj) | A05 | V1.3 | Recipient domain handling |
| CVE-2026-149608 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-x6ch-gcfq-43v6) | A08 | V9.1 | DKIM body headers |
| CVE-2026-45067 | [GitHub-reviewed](https://github.com/advisories/GHSA-qpmx-3rfj-7rhv) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-qpmx-3rfj-7rhv) | A05 | V1.3 | Message header integrity |
| CVE-2026-45070 | [GitHub-reviewed](https://github.com/advisories/GHSA-vqc8-7275-q272) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-vqc8-7275-q272) | A05 | V1.3 | MIME parameter names |

## symfony/process

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2024-51736 | [GitHub-reviewed](https://github.com/advisories/GHSA-qq5c-677p-737q) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-qq5c-677p-737q) | A05 | V1.2 | Windows executable resolution |
| CVE-2026-24739 | [GitHub-reviewed](https://github.com/advisories/GHSA-r39x-jcww-82v6) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-r39x-jcww-82v6) | A05 | V1.2 | Windows shell argument handling |

## symfony/routing

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2012-6431 | [GitHub-reviewed](https://github.com/advisories/GHSA-83c3-qx27-2rwr) | A01 | V8.2 | Protected route coverage |
| CVE-2026-118516 | [GitHub-reviewed](https://github.com/advisories/GHSA-xqw3-x93m-887x) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-xqw3-x93m-887x) | A01 | V4.1 | Compiled host matching |
| CVE-2026-133746 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-cpx6-mpfq-c6cr) | A02 | V1.2 | Generated route origins |
| CVE-2026-133754 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-wgv4-frv7-c8c5) | A02 | V1.2 | Route host placeholders |
| CVE-2026-149619 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-6hj3-p7rv-3rqf) | A01 | V4.1 | Optional route segments |
| CVE-2026-149620 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-9379-7gwm-r37r) | A01 | V4.1 | Localised route matching |
| CVE-2026-149621 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-xg54-hm27-cc7c) | A01 | V1.2 | Preserved query parameters |
| CVE-2026-45065 | [GitHub-reviewed](https://github.com/advisories/GHSA-72xp-p242-47p9) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-72xp-p242-47p9) | A01 | V4.1 | Route requirement matching |
| CVE-2026-48784 | [GitHub-reviewed](https://github.com/advisories/GHSA-h5x3-xfc9-m39h) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-h5x3-xfc9-m39h) | A02 | V1.2 | Generated path segments |
| GHSA-rjpm-qmq7-q85w | [GitHub-reviewed](https://github.com/advisories/GHSA-rjpm-qmq7-q85w) | A05 | V1.5 | XML route definitions |

## symfony/serializer

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2021-41270 | [GitHub-reviewed](https://github.com/advisories/GHSA-2xhg-w2g5-w95x) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2xhg-w2g5-w95x) | A05 | V1.2 | CSV export formulas |
| CVE-2026-118515 | [GitHub-reviewed](https://github.com/advisories/GHSA-h38r-xrmh-cwhr) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-h38r-xrmh-cwhr) | A05 | V5.2 | File object construction |
| CVE-2026-121623 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-pxj9-jh84-vhm5) | A01 | V5.3 | Data URI conversion |
| CVE-2026-122053 | [GitHub-reviewed](https://github.com/advisories/GHSA-hqp2-7rr8-hf26) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-hqp2-7rr8-hf26) | A01 | V15.3 | Nested property paths |
| CVE-2026-133752 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-qv8q-hf5w-5gjf) | A01 | V15.3 | Polymorphic ignored fields |
| CVE-2026-133761 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4xg9-mw5c-qq5p) | A06 | V2.4 | Nested CSV headings |
| CVE-2026-149609 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-vrhg-hcq7-w47f) | A06 | V2.4 | Overlapping CSV columns |
| CVE-2026-149611 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-jc94-c3hf-g97m) | A05 | V1.5 | XML document type handling |
| CVE-2026-149613 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-9xv3-qgw9-8gm6) | A05 | V5.2 | Request object conversion |
| CVE-2026-149614 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-7gg2-22c7-xxvj) | A06 | V2.4 | Conversion error handling |
| CVE-2026-149615 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-jjqw-67pp-2m33) | A01 | V15.3 | Interface serialisation groups |
| CVE-2026-149636 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2563-v3g9-73rj) | A06 | V2.4 | Deserialisation error collection |
| CVE-2026-151725 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-w3r4-vc2q-wmv2) | A06 | V2.4 | Nested union conversion |
| GHSA-j68w-pg49-f6vx | [GitHub-reviewed](https://github.com/advisories/GHSA-j68w-pg49-f6vx) | A05 | V1.5 | External references in XML input |

## symfony/yaml

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| CVE-2013-1348 | [GitHub-reviewed](https://github.com/advisories/GHSA-2r5h-6r7v-5m7c) | A05 | V1.3 | YAML evaluation settings |
| CVE-2013-1397 | [GitHub-reviewed](https://github.com/advisories/GHSA-7w53-hfpw-rg3g) | A08 | V1.5 | YAML object construction |
| CVE-2026-109413 | [GitHub-reviewed](https://github.com/advisories/GHSA-2v3c-qxhr-7vpv) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-2v3c-qxhr-7vpv) | A06 | V2.4 | Inline YAML depth |
| CVE-2026-123792 | [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-hwfg-qwvh-2wfx) | A06 | V2.4 | YAML document processing |
| CVE-2026-45133 | [GitHub-reviewed](https://github.com/advisories/GHSA-c2p3-7m5p-cv8x) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-c2p3-7m5p-cv8x) | A06 | V2.4 | Nested YAML blocks |
| CVE-2026-45304 | [GitHub-reviewed](https://github.com/advisories/GHSA-4qpc-3hr4-r2p4) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-4qpc-3hr4-r2p4) | A06 | V2.4 | YAML collection expansion |
| CVE-2026-45305 | [GitHub-reviewed](https://github.com/advisories/GHSA-9frc-8383-795m) · [Maintainer published](https://github.com/symfony/symfony/security/advisories/GHSA-9frc-8383-795m) | A06 | V2.4 | YAML preprocessing |

## yajra/laravel-datatables-oracle

| Reference | Source | Area | ASVS section | Verification focus |
| --- | --- | --- | --- | --- |
| GHSA-gqm7-fq99-9hmm | [Maintainer published](https://github.com/yajra/laravel-datatables/security/advisories/GHSA-gqm7-fq99-9hmm) | A05 | V1.2 | DataTables null ordering |
| GHSA-qrxh-g29w-pchr | [Maintainer published](https://github.com/yajra/laravel-datatables/security/advisories/GHSA-qrxh-g29w-pchr) | A01 | V8.2 | DataTables relationship searches |
