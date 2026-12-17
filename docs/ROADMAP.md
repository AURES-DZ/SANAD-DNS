# SANAD-DNS — خارطة الطريق (ROADMAP)

**آخر تحديث:** 2026-12-15 · **المصدر:** تدقيق محلي موثّق للكود + بحث منافسين من مصادر رسمية
**الحالة:** مقترحات مُدمجة — بانتظار إقرار جلسة التطوير القائدة وتنفيذها مرحلةً مرحلة

---

## 0. قاعدة التنسيق الثابتة (GitHub-first) — قاعدة ثابتة لا تُخالَف

1. **المهام الثقيلة على GitHub فقط:** بناء Rust، الاختبارات، clippy، بناء Android/APK،
   الـ-benchmarks والـ-fuzzing تعمل على GitHub Actions (multi-arch كما في `ci.yml`).
   الهاتف المحلي ممنوع فيه البناء الثقيل (القرص 98% ممتلئ، ~5.8GB حرة) — دوره:
   تحرير خفيف، مراجعة، ومزامنة عبر `phoneserver git` (push/pull) وسحب artifacts جاهزة.
2. **GitHub هو قناة التنبيه والمزامنة:** كل مهمة تُتبَّع بـ Issue/PR على
   `mecheri-abdellatif-dz/sanad-dns-core`، والفرع الحالي `fix/android-mvp` (PR #1) لا يُدمج في `main`
   ولا يُعدَّل إلا عبر CI أخضر. لا دمج في `main` دون خضرة كاملة.
3. **عدم مقاطعة الجلسات المشغولة:** التنبيهات تُرسَل للجلسة القائدة المنسّقة
   (`ربط Sanad-Dns وتجهيزه` — ses_d8a95ce0effeSXZychKCwr9NPZ) فقط، ولا تُرسَل مباشرة
   لأي جلسة فرعية مشغولة حالياً (مثل جلسة استعادة CI). تُنتظر تقاريرها ثم تُطبَّق التحديثات.
4. **إشعار عند انتهاء كل مهمة (إلزامي):** كل معلم ينتهي بتقرير إلى الجلسة القائدة يتضمن:
   رقم المهمة في الخارطة + commit SHA + حالة CI على GitHub + رابط الـ-artifact (إن وجد)
   + ملخص ما تغيّر. لا منعطفات صامتة طويلة — معالم صغيرة (دفعة + CI واحد + تقرير).
5. **تنبيهات وتحسينات:** عند تعثّر مهمة أو ظهور حاجة تحسين، تُرفع كملاحظة على الـ-Issue
   نفسه مع وسم الأولوية، وتُبلَّغ الجلسة القائدة — لا تُنفَّذ قفزات غير موثّقة.

> ملاحظة بيئية مثبتة: `git fetch/push` المحلي في هذه البيئة ينهار (`free(): invalid pointer`)،
> و`gh` غير مثبّت محلياً — لذلك المزامنة الفعلية مع GitHub تتم عبر أدوات الهاتف
> (phoneserver git) وجلسة التطوير القائدة، لا من هذه الجلسة البحثية.

---

## 1. الحالة المثبتة فعلياً في الكود (2026-12-15)

| المنطقة | الواقع الموثّق | الحكم |
|---|---|---|
| `dns-protocol` | `udp/tcp/doh/dot/doq_server.rs` حقيقية (191–356 سطراً) + `tls_config.rs` (185) + `upstream.rs` (717) | عملي جزئياً |
| `dns-protocol` | `udp.rs/tcp.rs/doh.rs/dot.rs/doq.rs` ما تزال stubs فارغة (24–29 سطراً، TODO) | كود ميت مكرر — يُحذف/يُوحَّد |
| `dns-resolver` | `selection.rs` (410) و`resolver.rs` (282) و`dnssec.rs` (235) حقيقية؛ مقابلها `router.rs/health.rs/upstream.rs` stubs | انقسام — يُوحَّد |
| `dns-cache` | `cache.rs` (821) + `ttl.rs` (480) | متقدم |
| `filter-index/parser` | FST/Trie/Fuse + parser كاملة (~1,500 سطر) | متقدم |
| `dns-engine` | `pipeline.rs` + `access_control.rs` (fail-closed) حقيقية؛ `request_handler.rs` stub | جزئي |
| `management-api` | ~50 handler وroutes (handlers.rs 1021 سطراً) لكن `auth.rs` و`Middleware` **فارغان تماماً** | ⚠️ API بلا مصادقة فعلية |
| `policy-engine / query-logger` | `evaluator/storage` حقيقية؛ `client/group/schedule/entry/retention` stubs | ناقص |
| الويب | **لا يوجد مجلد `web/` أصلاً** رغم ادّعاء README بوجود واجهة محفوظة | ⚠️ غائب كلياً |
| Android VPN | `SanadVpnService.processDnsPacket()` يعيد `null` دائماً — كل الحزم تمرّ كما هي؛ الـ-JNI موجود (868 سطر Rust) لكنه غير موصول بمسار الحزم | ⚠️ الاعتراض وهمي حالياً |
| Android UI | 15 Activity بـAppCompat (لا Compose رغم المواصفة)، حوارات إضافة قاعدة/قائمة وImport/Export كلها `TODO` Toast | هيكل فقط |
| الاختبارات | 101 إشارة `#[test]` في المصدر | قاعدة جيدة |
| CI | `ci.yml` يعمل على `main` فقط (push/PR) multi-arch + audit؛ لا يشمل فروع الميزات محلياً | يُوسَّع للفروع |
| بيئة | cargo 1.75 متوفر محلياً (خلافاً لملاحظة AGENTS.md القديمة)؛ القرص 98% | بناء محلي ممنوع عملياً |

## 2. مصفوفة المنافسين (من مصادر رسمية، ديسمبر 2026)

| الميزة | AdGuard Home v1.0 / 0.107.x | Pi-hole v6 (FTL 6.x) | Blocky 0.35 | Technitium 15.6 | RethinkDNS (Android) | SANAD-DNS اليوم |
|---|---|---|---|---|---|---|
| بروتوكولات خادم | UDP/TCP/DoH/DoT/DoQ/DNSCrypt | UDP/TCP/DoH/DoT (+upstream مشفّر) | DoH/DoT/DoQ upstream + DoH/DoH3 server | UDP/TCP/DoH/DoT/DoQ + recursive | عميل DoH/ODoH/DoT/DNSCrypt (لا خادم) | UDP/TCP/DoH/DoT/DoQ servers جزئية؛ DNSCrypt/DoH3 غائبان |
| حجب متقدم | قوائم + rewrites + blocked services | Antigravity (allowlist مشتركة) + regex | allow/deny + **deep CNAME inspection** + regex | CNAME cloaking + regex لكل عميل | قوائم + لكل تطبيق | قوائم/قواعد أساسية؛ لا CNAME-deep |
| إعادة توجيه شرطية | conditional forwarding | conditional forwarding | conditional forwarding | conditional للجميع (zones) + bulk forwarding | — | rewrites موجودة؛ conditional ناقص |
| Cache/prefetch | cache_ttl override | cache + serve-stale | prefetch + min/max TTL + negative TTL | cache + latency-based selection | — | S3-FIFO/W-TinyLFU مخطط؛ prefetch handler موجود API-wise |
| DNSSEC | validation | validation اختياري | validation + إعادة تحقق عند التقديم من cache | validation كامل (recursion/forward) | — | `dnssec.rs` موجود؛ rerun-on-serve غير مثبت |
| DHCP | مدمج | مدمج (dnsmasq) | ✘ | مدمج متعدد شبكات | ✘ | مخطط P8 فقط |
| واجهة إدارة | ويب معاد تصميمها v1.0 + بحث داخلي مخطط | ويب مدمجة في الثنائي + REST + pagination خادمية + Basic/Expert | بلا ويب (YAML) + Prometheus/Grafana | كونسول ويب + RBAC + TOTP | تطبيق Android كامل | **غائبة** (مواصفة UX فقط) |
| API/ملاحظة | REST | REST + Teleporter (export/import شامل) | metrics فقط | API + tokens غير منتهية + RBAC | — | REST واسعة لكن بلا Auth |
| Android | AdGuard Android (VPN كامل) | ✘ | ✘ | ✘ | VPN+Firewall لكل تطبيق+WireGuard split | هيكل؛ مسار الحزم stub |
| أمان حديث | إصلاح QUIC unbounded reads (GHSA 2026) | CSP/TOTP rate-limit/Teleporter hardening | rebinding protection كنوع ردّ مستقل | DoS CVEs 2026 عالجتها 15.x | per-app firewall | CORS fail-closed تمّ؛ Auth/CSP/TOTP غائبة |

**خلاصة:** SANAD-DNS يتفوق تصميمياً في محرك الفلترة/الكاش (FST+Fuse, S3-FIFO) وفي التكامل
Android+MCP، لكنه متأخر في: (1) إغلاق مسار VPN الفعلي، (2) مصادقة الـ-API، (3) الواجهة،
(4) CNAME-cloaking وconditional forwarding، (5) observability (Prometheus)، (6) Teleporter.

## 3. الأولويات الحرجة P0 (قبل أي ميزة جديدة)

| # | المهمة | معيار القبول | أين |
|---|---|---|---|
| P0-1 | إكمال مسار حزم VPN فعلي: تحليل IP/UDP/TCP، استخراج DNS (53)، معالجة عبر `SanadCore.processQuery`، إعادة بناء الردّ، تمرير ما عداه عبر TUN socket حقيقي (لا كتابة عكسية للـ-TUN)؛ دعم `addAllowedApplication` لاستثناء SANAD نفسه | على محاكي/CI: استعلام DNS من تطبيق آخر يمرّ بالمحرك ويُحجب/يُسمح حسب القواعد؛ لا حلقات | Android |
| P0-2 | مصادقة إدارة حقيقية: Argon2id + جلسات آمنة (HttpOnly/Secure/SameSite) أو tokens، CSRF، CORS موجود fail-closed يُبقى، rate-limit على تسجيل الدخول/TOTP؛ افتراضياً bind على localhost فقط | كل routes الإدارة خلف auth؛ اختبار اختراق آلي في CI يفشل بلا توكن | management-api |
| P0-3 | حذف/توحيد الـ-stubs المكررة: حذف `doh.rs/dot.rs/doq.rs/tcp.rs/udp.rs` الفارغة أو تحويلها لواجهات رقيقة فوق `*_server.rs`؛ توحيد resolver (إما إكمال router/health/upstream أو حذفها لصالح selection)؛ إكمال `request_handler` أو حذفه | لا ملفات TODO فارغة؛ `cargo clippy -D warnings` أخضر | تنظيف |
| P0-4 | CI على كل الفروع: توسيع triggers لتشمل `fix/**` و`feature/**`، إضافة jobs: nextest (إن توفر في runner)، cargo-audit/deny، وAndroid build (عند تجهيز SDK/NDK في runner فقط) | كل فرع عليه CI أخضر/أحمر ظاهر على GitHub | .github |
| P0-5 | تحديث Hickory إلى 0.26.4+ (إصلاح GHSA: قارئ DoQ بلا timeout) وضبط timeouts لكل upstream/stream؛ منع unbounded reads في QUIC (درس AdGuard 0.107.78) | `cargo audit` نظيف؛ timeouts موثّقة في الكونفيغ | dns-protocol |
| P0-6 | اختبارات تكاملية لمسار الـ-pipeline (cache→filter→safe-search→parental→upstream→cache) + اختبار VPN packet على مستوى الوحدة (IP parse) | `cargo test --workspace` (في CI) أخضر مع تغطية للمسارات الحرجة | tests |

> ملاحظة: جلسة «استعادة CI وإصلاح المرحلة صفر» المشغولة حالياً تُكمل P0-4/P0 جزئياً —
> لا تُقاطَع؛ تُدمج هذه الخارطة بعد تقريرها.

## 4. مقترحات P1 (دمج أفضل ميزات المنافسين)

1. **Deep CNAME inspection** (Blocky/Technitium): فحص سلسلة CNAME كاملة عند الحجب، لا اسم الاستعلام فقط — يغلق ثغرة cloaked trackers.
2. **Conditional forwarding لكل عميل/مجموعة** + تكامل upstream لكل عميل في `selection.rs` (المخطط موجود؛ يُفعَّل فعلياً).
3. **Prefetch + Serve-Stale (RFC 8767)** مضبوطان: prefetch للعناوين المتكررة (عتبة >5/ساعتين كافتراضي، قابل للضبط) مع سقف حركة صادر؛ serve-stale عند فشل الـ-upstream فقط.
4. **Prometheus `/metrics`** (Blocky): QPS، p50/p95، cache hit، blocked%، زمن upstream، RSS — بصيغة تتوافق مع Grafana dashboards الجاهزة.
5. **Teleporter** (Pi-hole): export/import شامل (كونفيغ + قوائم + عملاء + rewrites) بملف واحد موقّع اختيارياً — بديل أعمق من Import/Export الـ-TODO في Android.
6. **واجهة ويب (حسب DESIGN_SPEC Phase 2):** Axum يخدم static خفيف؛ Dashboard أولاً (صحة المحرك/الحماية/الفلاتر + KPIs مع وحدة ونافذة زمنية)، سجل استعلامات بـ-pagination خادمية (درس Pi-hole v6) وبحث فوري، Command Palette، عربي RTL أولاً + إنجليزي، وضع Basic/Expert (درس Pi-hole). التحديث الحي عبر SSE/WebSocket لا polling.
7. **RBAC متعدد المستخدمين + TOTP** (Technitium/Pi-hole): أدوار (admin/viewer)، tokens غير منتهية للمكاملة، rate-limit على 2FA.
8. **Antigravity-style allowlists مشتركة:** قوائم سماح قابلة للاشتراك/التحديث التلقائي بنفس آلية قوائم الحجب.
9. **Android:** ترحيل تدريجي لـCompose، حوارات إضافة قاعدة/قائمة حقيقية (بدل Toast الـ-TODO)، Import/Export فعلي عبر SAF، per-app exclusion (استثناء التطبيق من VPN) و«حظر التطبيقات الجديدة افتراضياً» (درس RethinkDNS) — كمرحلة لاحقة بعد P0-1.
10. **DHCP:** تُقيَّم بعد استقرار الأساسيات — AdGuard/Pi-hole/Technitium لديها؛ SANAD مخطط P8. الأولوية P2 إلى أن تُغلق P0/P1.

## 5. مقترحات P2 (تميّز تنافسي)

- **Oblivious DoH (RFC 9230)** كعميل upstream (خصوصية ضد الـ-resolver نفسه) — RethinkDNS يدعمه.
- **DDR/SVCB (RFC 9460/9461):** اكتشاف الـ-resolver المخصص عبر SVCB — ميزة مبكرة على Android حديث.
- **Recursive resolver كامل اختياري** (Hickory recursor تجريبي — يُختبر خلف feature flag مع مقارنة Technitium) + QNAME minimization (RFC 9156) + ECS اختياري (RFC 7871) للـ-forwarding.
- **DoH3 للخادم** (HTTP/3 عبر quinn/h3) — Blocky يدعمه؛ يُرحَّل بعد استقرار DoQ.
- **Home Assistant / mDNS discovery** للعملاء المحليين تلقائياً.
- **WireGuard split-tunnel على Android** (RethinkDNS): خارج نطاق DNS الصرف — يُقترح تأجيله وعدم تشتيت الفريق.
- **K8s/Helm + Docker Alpine صغير** (درس Blocky/Pi-hole v6): صورة <30MB، stateless افتراضياً.

## 6. الأداء والسرعة والكفاءة (قابلة للقياس على GitHub فقط)

| الأداة/الممارسة | الاستخدام في CI | الهدف |
|---|---|---|
| `dnsperf` (PowerDNS) + `flamethrower` (DNS-OARC) | job أسبوعي/عند PR للمسار الحار: QPS + p99 على نفس الهاردوير مقابل AdGuard Home | QPS ≥ AdGuard، p99 ≤، RSS ≤ −20% |
| Criterion.rs | benches للمحرك/الكاش/الفهرس في كل PR يمسّ المسار الحار | لا انحدار >3% دون مبرر موثّق |
| cargo-nextest | تسريع الاختبارات وتوازي آمن في الـ-runners | زمن suite أقل من cargo test الخام |
| samply / cargo flamegraph | على runner عند الحاجة فقط (لا محلياً) | أي flamegraph يُرفق بالـ-Issue |
| proptest + cargo-fuzz | fuzz للـ-parser والـ-codec كـ-job مجدول | لا crash على مدخلات خبيثة |
| Android Macrobenchmark + Baseline Profiles | في GitHub (emulator مكلف — يُقاس على جهاز حقيقي يدوياً عند الإصدار) | بدء بارد وسكرول سلس |

قواعد: لا ادّعاء أداء دون baseline على نفس الجهاز والقواعد والاستعلامات (ADR-009 قائم)؛
القياس أولاً ثم التحسين (غيّر الخوارزمية قبل الـ-micro-opt)؛ أي تحسين >10% يُوثَّق في ADR.

## 7. المظهر وتجربة المستخدم

- هوية **Adaptive Neo-Industrial** (DESIGN_SPEC) قائمة كمرجع — التنفيذ يبدأ بلوحة Web لا Android
  (لأن Android يحتاج SDK غير متوفر محلياً؛ البناء في GitHub أو جهاز حقيقي).
- مبادئ حاكمة: وضوح فوري (هل المحرك يعمل؟ هل الشبكة محمية؟)، ذكاء متدرج (أساسي/متقدم/خبير)،
  صفر احتكاك (حجب/سماح نطاق في نقرة)، شرح قابل للتدقيق (OBSERVED مقابل INFERRED مقابل RECOMMENDED)،
  ضبط بصري (لا glow زائد).
- عربي RTL درجة أولى (IBM Plex Sans Arabic) + إنجليزي، خط JetBrains Mono للقيم التقنية،
  أهداف لمس ≥48dp، احترام `prefers-reduced-motion`، تباين WCAG AA كحد أدنى.
- Android: الانتقال لـCompose تدريجياً مع الحفاظ على الـ-Activities العاملة؛ حالة VPN واضحة
  دائماً في الواجهة الرئيسية مع زر واحد إيقاف/تشغيل وسبب عند الفشل (لا Snackbars ميتة).

## 8. خارطة المراحل المنقّحة (تُكمّل P3–P9 القائمة ولا تلغيها)

| المرحلة | المحتوى (بعد إدماج هذا البحث) | بوابة القبول |
|---|---|---|
| P0 (الآن) | إغلاق Phase 0 على GitHub خضراء + P0-1..P0-6 أعلاه | CI أخضر على الفرع + artifact + اختبارات مسار حزمة |
| P3 | كونفيغ/API: إكمال Auth جلسات/RBAC/TOTP + OpenAPI موثّق | اختبارات auth في CI |
| P4 | فلترة: CNAME-deep + allowlists مشتركة + Teleporter v1 | اختبارات differential ضد AdGuard |
| P5 | نواة DNS: conditional forwarding فعلي + prefetch/serve-stale مضبوطان | benches: لا انحدار p99 |
| P6 | تشفير: Hickory 0.26.4+، DoH3 تجريبي، timeouts شاملة، DNSSEC re-validate-on-serve | audit نظيف + fuzz أخضر |
| P7 | منصة إدارة: Web Dashboard (لوحة+سجل+command palette, RTL) + Prometheus metrics | مراجعة بصرية حسب DESIGN_SPEC §8 |
| P8 | توسّع: Android Compose + per-app exclusion + تقييم DHCP + recursive اختياري | Macrobenchmark + اختبار جهاز حقيقي |
| P9 | إنتاج: hardening، pen-test داخلي، SBOM وتوقيع releases، docs نهائية | security audit خارجي/ذاتي موثّق |

## 9. الأدوات والمهارات (مستخدمة أو مقترح تثبيتها — كلها على GitHub لا الهاتف)

**مهارات محملة لهذا البحث:** `research-summarize` (مصادر رسمية أولاً وفصل الحقائق عن التوصيات)،
`rust`، `performance` (قياس قبل التحسين)، `security-audit`، `backend-api`، `web-frontend`،
`mobile-android`، `testing`. **وكلاء بحث متوازون:** منافسو الخوادم / منافسو Android وUX / أداء وبروتوكولات Rust.

**أدوات CI مقترح إضافتها لـ-workflows (تُثبَّت في runners فقط):**
`gh` (إدارة Issues/PR من الجلسات)، `cargo-nextest`، `criterion` (benches)،
`cargo-fuzz` + `proptest` (jobs مجدولة)، `dnsperf`، `flamethrower`،
`samply` (عند الحاجة لملفات flamegraph). الموجود أصلاً: `cargo-audit` + `cargo-deny` + trufflehog.
**لا يُثبَّت شيء ثقيل على الهاتف** (Android SDK/NDK بيانتهما في runners/أجهزة المطور).

## 10. المصادر (رسمية)

- AdGuard Home v1.0: https://adguard.com/en/blog/adguard-home-v-1-0.html — وCHANGELOG (QUIC GHSA): https://github.com/adguardteam/adguardhome/releases
- Pi-hole v6: https://pi-hole.net/blog/2025/02/18/introducing-pi-hole-v6/
- Blocky: https://0xerr0r.github.io/blocky/latest/configuration/ (caching/prefetch/DNSSEC/DNS64)
- Technitium: https://technitium.com/dns/ (recursive، ECS، QNAME minimization، RBAC/TOTP)
- RethinkDNS: https://github.com/celzero/rethink-app (VPN/DNS/Firewall لكل تطبيق، ODoH/DNSCrypt)
- Hickory DNS: https://github.com/hickory-dns/hickory-dns/releases (0.26.4 — GHSA DoQ timeout)
- DNS-OARC flamethrower: https://github.com/DNS-OARC/flamethrower

## 11. ملحق وكيل بحث الخوادم (مُدمج 2026-12-15) — تصحيحات وإضافات

**تصحيح مرجع حاسم:** مصفوفة التوافق الحالية متأخرة عن AdGuard الفعلي — AdGuard Home
(v1.0.2 / 0.107.80 تقريباً) يملك أصلاً: تقديم DoH3 وupstream ‏`h3://`، DNS64، DDR/SVCB،
Optimistic Cache، جداول Blocked Services لكل عميل، أوضاع upstream ‏(load_balance/parallel/fastest)
+ ‏`fallback_dns` منفصل. يجب تصحيح المصفوفة وإعادة تأسيس المرجع إلى v1.0.2 قبل ادّعاء
التوافق. إصدارات المنافسين المرجعية: Pi-hole FTL v6.9، Blocky v0.38.0، Technitium v15.6.2.

**إضافات ترفع لأولوية أعلى مما في §4:**
1. **Anti-amplification ناضج (P0):** rate-limit حسب شبكة فرعية (v4 /24، v6 /64) + whitelist،
   رفض ANY، دمج الطلبات المتطابقة المتزامنة `pending_requests` ضد التسميم — مع اختبارات differential.
2. **فحص الردّ لا الطلب فقط (P0):** CNAME-cloaking + حجب IP الردّ ضد القوائم (Blocky/Technitium).
3. **DHCPv4/v6 يُرفع من P2 إلى P1** (قرار للجلسة القائدة): بلا DHCP يصعب التسويق كمنصة منزلية
   أمام AdGuard/Technitium؛ ويمنح أسماء عملاء تلقائية من الـ-leases. يُنفَّذ بعد P0.
4. **DNS64 (RFC 6147)** مع prefixes/exclusion — غائب كلياً من الخطة الحالية، يُضاف P1.
5. **Docker رسمي multi-arch + healthcheck** و**OpenAPI منشور** لنسخة Axum — P1.
6. **OTA موقّعة مع rollback وقنوات stable/beta** + قفل محاولات دخول (auth lockout) — P1.
7. **فاصل تحديث قوائم صريح + تجميع/إزالة تكرار + قوائم محلية آمنة** في L1 (لا L2 فقط) مع hot-swap ذرّي.
8. **تصليب DNSSEC validator** بدروس Blocky v0.37 (NSEC proofs، حدود RSA، ANY/DNAME/CD) — P1.
9. **حسم تناقض داخلي:** L3 يعد بـShared Cache عبر العملاء بينما ADR-004 يشترط عزل `policy_context` — يُحسم ADR جديداً.
10. **عشوائية 0x20** لطلبات upstream عبر UDP حتى في وضع Forwarding (درس Unbound) — P1 رخيص.
11. **P2 استراتيجية:** Clustering/HA بلا Redis (وفاءً لهدف «لا Redis»)، Zones ‏Authoritative اختيارية،
    واجهة Apps محدودة (DNS64/Rebinding/Split-Horizon كقوالب)، Persistent cache على القرص اختياري،
    EDE/ECS/PROXY-protocol/Padding، تشخيص ذاتي + TLS تلقائي + بحث واجهة (معلنة لدى AdGuard — سبقٌ سيادي ممكن).

## 12. ملحق وكيل بحث Android/UX (مُدمج 2026-12-15)

**خلاصة:** مواصفة UX (`docs/ux/DESIGN_SPEC.md`) ممتازة تصميمياً — الفجوة تنفيذية كاملة:
سبع عادات عالمية عند كل المنافسين (زر واحد، QS Tile، إشعار بعدّادات، إيقاف مؤقت بمؤقّت،
حجب/سماح بلمسة من السجل، اختبار «لماذا حُجب؟»، نسخ احتياطي قابل للاستيراد) غائبة كلها.

**فجوات مثبتة بالكود (توسّع P0):**
1. نموذج تشغيل بزرّين متناقضين (محرك×VPN) بلا مصدر حقيقة حالة واحد — يخالف Instant Clarity؛
   `BootReceiver` يشغّل الخدمة الخلفية لا VPN بعد الإقلاع؛ خدمتان تتصارعان على `SanadManager.start()`.
2. JNI لـ`addCustomRule/removeCustomRule/getCustomRules/updateFilterList/getFilterLists` stubs
   تعيد نجاحاً كاذباً/`[]` — تنتهك «لا أزرار ميتة» وتخدع المستخدم.
3. ثلاث شاشات بلا Adapters (QueryLog/CustomRules/FilterLists)؛ محوّل السجل معلّق والنتائج تُهمل.
4. إعدادات Preference غير موصولة بالمحرك أبداً؛ `reloadConfig/clearCache` بلا أي مستدعٍ؛
   شاشات تشخيص/كاش على JNI جاهز غير معرّضة (4 عدّادات فقط، لا مخططات رغم MPAndroidChart).
5. لا عربية فعلية: لا `values-ar` رغم `supportsRtl=true` (نصوص إنجليزية مكتوبة يدوياً في الكود).
6. هوية بصرية غير مطبقة: ألوان Android الافتراضية لا رموز المواصفة (`#090E19/#3987FF`)،
   لا مفتاح ثيم داخل التطبيق؛ إتاحة غائبة (لا TalkBack/تباين مقاس).
7. لا Tile/Widget/Shortcuts؛ إشعار نصي ثابت بلا عدّادات ولا Pause؛ لا تجاوز لكل تطبيق.
8. سجل بلا تفسير: لا قاعدة مطابقة/سبب/upstream/TTL/تطبيق مالك؛ JNI يمرّر `rcode/start/end=None`
   فلا بحث زمني/حالة، ولا حجب من الصف.
9. أداء/بطارية غير محكوم: polling كل 5s بلا إيقاف خلفي، نسخ حزمة لكل packet،
   `static mut` عامة، تبعيات ضخمة بلا استخدام (Compose/Room/Retrofit...) + APK رباعي الـABI،
   و**صفر اختبارات** Android (`src/test`/`androidTest` غير موجودين).
10. ثقة: `backup_rules` يشير لملفات غير منشأة (`sanad.db/sanad.yaml`)، توقيع Release يقع
    على مفتاح Debug عند غياب متغيرات CI، SharedPreferences عادية رغم اعتماد Encrypted.

**ميزانية قبول مقترحة (تُعتمد رسمياً قبل القياس في CI — أهداف داخلية لا أرقام منافسين):**
بدء بارد ≤600ms وسيط · تشغيل→VPN قائم ≤2s p95 · حجم arm64 ≤15MB (مرجع Blokada5 ‏21.2MB كلياً) ·
بطارية DNS-فقط ≤1%/24h شاشة مطفأة وWakelocks=0 · PSS ≤120MB وسجل معروض ≤1000 صف خلفياً ·
Ack نقرة ≤100ms وتطبيق فعلي ≤300ms · كلفة محلية مضافة P95 ‏≤5ms فوق الـ-upstream ·
ويب LCP ‏≤1.5s وJS أول gzip ‏≤200KB · بحث سجل 100k: أول نتيجة ≤500ms أو تقدّم/إلغاء ≤200ms
(درس مسح AGH غير المحدود #8820) · `values-ar` ‏= 100% بلا نص يدوي (lint)، تباين ≥4.5:1، لمس ≥48dp.

**P0-UX (صدق منتج — قبل الإطلاق):** (1) حالة حماية واحدة بزر واحد + Boot يستأنف VPN فعلياً؛
(2) مسار حزم حقيقي بـ`protect()` دون نسخ Kotlin لكل حزمة أو تضييق الادعاء صراحة؛
(3) إنهاء stubs القواعد/القوائم + Adapters بـDiffUtil + حوارات تحقق (grep TODO في الواجهات = 0)؛
(4) توصيل كل إعداد بالمحرك (تفضيل→config→reload→تأكيد/تراجع + Flush في الرئيسية)؛
(5) سجل مفسِّر: بحث/ترقيم مؤشري 20–100، تفصيل صف كامل، حجب/سماح ≤2 نقرة، CSV عبر SAF؛
(6) عربي RTL إنتاجية (values-ar + خط عربي + start/end)؛ (7) QS Tile + إشعار بعدّادات؛
(8) Pause بمؤقّت 5/15/30د؛ (9) انضباط بطارية/حجم (لا polling خلفي، حذف تبعيات ميتة، split لكل ABI)؛
(10) نسخ احتياطي حقيقي (تصدير/استيراد SAF + تحقق + نسخ ما قبل الاستعادة)، إلغاء توقيع Debug.

**P1-UX:** تجاوز لكل تطبيق (بنوك/بث مسبقاً)، شاشة قوائم كاملة + «اختبر نطاقاً» ≤1s،
شاشتا كاش/تشخيص على JNI الجاهز، رسوم قابلة للنقر (نقطة→سجل مفلتر، §4 مواصفة)،
probe سرعة upstreams، ثيم تطبيق داخلي برموز المواصفة، خصوصية سجل مرئية،
تأهيل ما بعد التثبيت (Always-on + إعفاء بطارية)، قفل بصمة اختياري،
ويب: Command Palette ‏Ctrl-K + إيقاف polling عند `document.hidden` (الحيّ عملياً = polling بمؤشر لا WebSocket — درس الرسميات الأربع).

**P2-UX (قرار منتج):** مزامنة سحابية (تتعارض مع السيادي — بديلها ملفات مشفرة يملكها المستخدم)،
proxifier متعدد الأنفاق (Rethink)، ترشيح HTTPS ‏(**خارج النطاق** صراحةً — خندق AdGuard بكلفة أمنية عالية)،
Widget/Tasker Intents/Lockdown، رقابة أبوية عاملة بجداول، قواعد لكل عميل عند وضع LAN،
منصة ترجمة عربية مجتمعية (Weblate) بوصفها بوابة إصدار.

**دروس منافسين حاكمة:** Rethink ‏(START واحد + Tile + ‏.rbk كامل + per-app)؛
AdGuard Android ‏(Recent Activity بنقرة + Assistant من الإشعار)؛ Blokada5 ‏(21.2MB + QS)؛
Intra ‏(one-tap + إشعار سري + Always-on)؛ Nebulo ‏(وضع Non-VPN كخادم محلي، صيانته متوقفة منذ 2021
— تحذير استدامة)؛ ويب ‏(pagination مؤشرية + اختبار قاعدة مدمج + Pause عالمي في كل منتج ناجح).

## 13. ملحق وكيل بحث الأداء/البروتوكولات (مُدمج 2026-12-15) — عيوب P0 مثبتة بالكود

> النسخة المقفلة فعلياً `hickory-*: 0.26.4` (Cargo.lock) — تحديث الـ0.26.4 المقترح سابقاً
> متحقق أصلاً؛ الخطر المتبقي: موجة GHSA في 0.26.2/0.26.3 (تحقق DNSSEC + DoS الـrecursor)
> وتفعيل `dnssec-ring` على `hickory-proto` وحده لا يكفي (التحقق هاجر إلى `hickory-net`).

**عيوب P0 موثّقة سطراً بسطر (تحققت منها جلسة البحث مباشرة):**
1. **DNSSEC وهمي:** `validate_record_rrsig` في `dns-resolver/src/dnssec.rs:147-150` يعيد
   `Ok(true)` placeholder دائماً. الحل: `hickory-net/resolver` بميزات `dnssec-{ring|aws-lc-rs}`
   خلف وضع تحقق افتراضي، أو إيقاف الادعاء في UI/config حتى إنجازه. (مرجع تصليب: دروس Blocky v0.37
   السبعة + RFC 9905 إبطال SHA-1.) قرار معماري مطلوب: تبنّي transports/تحقق Hickory فعلياً
   أو الاكتفاء بـ`hickory-proto` للـwire فقط — الوضع المنتصف الحالي أخطر الخيارين.
2. **DoH بنصّ واضح:** `doh_server.rs` يقبل `TcpListener` عادياً ويخدم `hyper http1` مباشرة
   (`listener.accept()` ← `TokioIo`، بلا TlsAcceptor) وحقل `tls_config` غير مستخدم في حلقة القبول —
   لا تشفير ولا HTTP/2. الحل P0: إنهاء TLS فعلي عبر `tls_config` الموجود + H2؛ ثم DoH3 عبر ميزة
   Hickory ‏`h3-*` ‏(P1). مع مهلات وحدود اتصالات (درس X41: غياب timeouts سابقاً = استنزاف موارد).
3. **فساد أنواع في الـ-cache:** `CachedRecord::to_record()` يحوّل كل ما عدا A/AAAA/CNAME/TXT/NS/MX/SOA/PTR
   إلى `RData::NULL` (`cache.rs:251,298`) — ‏SVCB/HTTPS/DS/CAA/SRV تُفسد عند الاسترجاع.
   الحل: تخزين rdata خاماً مع نوعه أو قالب wire كامل للرد (packet-cache: patch للـID/TTL عند التقديم).
4. **Serve-stale مخالف RFC 8767 ومتضارب المسارين:** `resolver.rs` يقدّم stale فوراً بـTTL=0،
   بينما `pipeline.rs` يتحقق `!is_expired` فيتجاهل stale عملياً؛ ونافذة السماح تُحسب من الإدراج
   لا من الانقضاء. الحل: آلة حالة fresh ← محاولة تحديث (مؤقّت ~1.8s) ← stale بـTTL=30 +
   تحديث خلفي single-flight، منع تخزين TTL=0، سقف max-stale ‏1–3 أيام، توحيد المسارين.
5. **ECS يُرمى في المسار الساخن:** `DnsCacheKey::simple()` (pipeline+resolver) يسقط
   `ecs_context/policy_context` رغم تصميم المفتاح الغني — ردود CDN مُنطَّقة قد تُقدَّم لغير أهلها.
   الحل: مفتاح بـ(scope-prefix) ومطابقة احتواء؛ ECS upstream اختيارياً (افتراضياً معطّل، /24 و/56).
6. **سلبي غير محدود:** `DashMap` سلبي منفصل (`cache.rs:334`) بلا سقف بايتات/عدد — سطح استنزاف
   كلاسيكي بأسماء NXDOMAIN عشوائية. الحل: نفس bound الـcache بالبايتات + اختبار تلوث 10k اسم.
7. **ازدواج تشفير:** `tokio-rustls 0.24` يجرّ rustls 0.21 بجانب 0.23؛ quinn بـaws-lc-rs —
   يُوحَّد مزوّد واحد (ring أو aws-lc-rs) عبر الكل (حجم .so على ARM + صيانة). يُقاس قبل الاعتماد.
8. **CI لا يحجب:** خطوات audit/deny/الأمنية بـ`continue-on-error: true` (ci.yml:120,124,128,192).
   الحل: ratchet — تحذير أسبوعاً ثم حجب عند high/critical.
9. **Matcher يعمل دائماً:** `RegexSet` يُستدعى في كل استعلام حتى عند سلبية الـFuse، و`add_rule`
   يعيد بناء كل الفهارس. الحل: literal-prefilter بلا false-negative + فصل فئات القواعد
   (exact/suffix/wildcard) + overlay للتجاوزات الصغيرة (ADR-003 أصلاً) بدل إعادة البناء الكاملة.

**معايير حديثة — تطبيق مضبوط للوضع:** SANAD ‏forwarder اليوم؛ QNAME minimization ‏(RFC 9156)
و0x20 ‏(UDP فقط) وظيفة الـupstream ما لم يُفعَّل recursor (تجريبي رسمياً في Hickory:
benchmarkها #3435 يُظهر TCP ‏≈7.7× أبطأ من Unbound وtimeouts تحت 4 مولّدات رغم تفوّق DoT).
DDR/SVCB: ‏RFC 9460 أنواع، 9461 ربط DNS، **9462 هو DDR** (`_dns.resolver.arpa`)، 9463 DNR —
يُضاف responder خادمي بعد إصلاح تخزين SVCB (بند 3). ‏ODoH ‏(RFC 9230) ‏P2 بحثي فقط.
DoQ ‏(RFC 9250): إضافة إعادة استخدام اتصال + حدود streams + مهلة handshake.

**منهجية قياس صحيحة (تُقاس على GitHub/مختبر فقط):** فصل المولّد عن الخادم على LAN منفصل ·
أربعة workloads منفصلة (cached-hit / mixed Zipf / cold-unique / filter-hit) لا تُخلط ·
ابحث عن «الركبة» (knee) بمعدّل تصاعدي لا الذروة القصوى · الأدوات الكلاسيكية (dnsperf/flamethrower)
تعطي المتوسط فقط — ‏P99 من histogram خادمي (Prometheus) مع نشر الفقدان/timeouts دائماً ·
RSS = ذروة `VmHWM`/cgroup لا خمول، وسقف الـcache بالبايتات لا الإدخالات.
أهداف ARM تقديرية للتحقق (لا قياسات): UDP ‏cached ‏20–60k QPS ‏(P99<2ms LAN) ·
مع فلترة كاملة 1M قاعدة 10–40k · ‏cold-miss محلي 2–10k · ‏DoT/DoQ مُعاد 5–20k ·
مصافحة لكل استعلام 300–2k/s (الخانق تشفير) · RSS إقلاع <50MB.

**أدوات مقترح إضافتها لاحقاً في CI (تُثبَّت في runners فقط):** `cargo-nextest` (عزل/توازي) ·
Criterion ‏(benches: cache/matcher/codec/بناء اللقطة، بلا انحدار >3% بصمت) ·
`proptest` ‏(round-trip codec، لا-false-negative للـFuse، تكافؤ packet-cache) ·
`cargo-fuzz` ليلياً على 3 أسطح فقط: ‏`Message::from_vec` + parser القواعد + ‏`Snapshot::from_bytes`
(سطح ملف غير موثوق!) · flamegraph/samply/tokio-console عند الحاجة من الـIssue ·
Android: Macrobenchmark على جهاز فعلي + Baseline Profiles لواجهة Kotlin
(**لا تسرّع .so الأصلي** — للنواة Simpleperf/Perfetto).

**سياسات Cache — خلاصة:** ابقَ على quick_cache (S3-FIFO) مع توحيد السلبي داخل نفس الـbound؛
الأوزان بـ(TTL المتبقي × الحجم) لا تكرار فقط؛ المنتهي يُطرد قبل الطازج؛
جرّب moka/SIEVE لاحقاً فقط ببنك مقارنة على traces DNS حقيقية — الـtrace المحلي هو الحكَم.

## 14. تذكرة مراقبة #1 (2026-12-15) — رصد الردود المزورة عبر UDP والسقوط إلى TCP

**المصدر الرسمي:** Technitium DNS Server CHANGELOG v13.4 (ما زال حاضراً في خط 15.x):
"Implemented resolver to detect spoofed DNS responses over UDP and switch to TCP to mitigate
cache poisoning (RebirthDay Attack CVE-2024-56089)" —
https://raw.githubusercontent.com/TechnitiumSoftware/DnsServer/master/CHANGELOG.md

**الفجوة:** نموذج التهديد عندنا يذكر مطابقة ID/المنفذ فقط؛ آلية الرصد والسقوط إلى TCP غير
موجودة في أي قسم سابق من هذه الخارطة (تحقق بالبحث النصي: spoof/RebirthDay بلا نتائج).

**البند المقترح (P1 أمني):** في مسار الـ-upstream عبر UDP، عند رصد ردّ مشتبه (وجهة/منشأ غير
متوقع أو ردّ ثانٍ متناقض لنفس الاستعلام قبل اكتماله وفق خوارزمية الرصد المعتمدة)، يُهمل الردّ
المشتبه، تُعاد نفس الاستعلامات عبر TCP، ويُسجَّل عدّاد `spoof_detected` في `/metrics`.
لا يُخزَّن أي ردّ مشتبه في الـ-cache تحت أي ظرف.

**معايير القبول:** (1) اختبار تكامل في CI: upstream مزيف يرسل رداً مزوراً أولاً ثم صحيحاً عبر TCP
← النتيجة النهائية هي الرد الصحيح فقط، والرد المزور لا يدخل الـ-cache (فحص عبر استعلام ثانٍ)؛
(2) عدّاد `upstream_udp_spoof_detected` يظهر في `/metrics` ويزداد مرة واحدة للواقعة؛
(3) الإعداد قابل للتعطيل صراحة في الكونفيغ مع توثيق مخاطرة التعطيل؛
(4) لا انحدار أداء: benchmark ‏cached-hit (UDP سليم) بلا تغيّر p99 ‏>3%.

## 15. تذكرة مراقبة #2 (2026-12-15) — تتبّع ملفات شهادة TLS وإعادة تحميلها الساخن

**المصدر الرسمي:** AdGuard Home CHANGELOG v0.107.72 (2026-02-19): "AdGuard Home now tracks
the TLS certificate and key files for updates and reloads them after any updates are detected
(#3962)" — https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/CHANGELOG.md

**الفجوة:** عندنا تُحمَّل الشهادة/المفتاح مرة واحدة عند الإقلاع ضمن `tls_config`
(`dns-protocol/src/tls_config.rs` يقرأ `cert_path` ثابتاً)؛ أي تدوير شهادة (مثلاً Let's Encrypt
كل 90 يوماً) يتطلب إعادة تشغيل الـ-daemon وانقطاع الخدمة. البند غير موجود في أي قسم سابق
(تحقق نصي: cert reload/تتبع شهادة بلا نتائج).

**البند المقترح (P1 تشغيلي/أمني):** مراقبة ملفي الشهادة والمفتاح المهيَّأين في `tls_config`،
وعند تغيّرهما: التحقق من الزوج الجديد كاملاً (تطابق شهادة/مفتاح، صلاحية التواريخ، سلسلة الثقة)،
ثم التبديل الذرّي (`ArcSwap` كما في نمط المشروع) للخوادم الفعالة (DoT/DoH/إدارة) دون إعادة تشغيل
ودون إسقاط الاتصالات القائمة؛ عند فشل التحقق: الإبقاء على الزوج القديم الصالح + تسجيل/عدّاد تنبيه،
ومنع أي سقوط للنصّ الواضح.

**معايير القبول:** (1) اختبار CI: استبدال ملفي الشهادة أثناء التشغيل ← تُقدَّم الشهادة الجديدة
في أول مصافحة TLS تالية دون إعادة تشغيل العملية؛ (2) زوج مفتاح غير مطابق ← يبقى القديم عاملاً
ويظهر خطأ مُصنّف في السجل وعدّاد `tls_cert_reload_failed` في `/metrics`؛ (3) حذف/نقل الملف مؤقتاً
أثناء الكتابة الذرّية للمدوِّر لا يسبب crash ولا تقديماً جزئياً؛ (4) الاتصالات القائمة لا تُقطع.

## 16. تذكرة مراقبة #3 (2026-12-15) — كشف النطاقات المولّدة خوارزمياً (DGA) محلياً

**المصدر الرسمي:** توثيق NextDNS لملفات تعريف الحماية يعرّف حماية مستقلة مفعّلة بمفتاح
`algorithmicallyGeneratedDomains` ("Algorithmically generated domains") إلى جانب
`aiThreatDetection`، وموقعهم يصف تحليل أسئلة/أجوبة DNS لحظياً لكشف السلوك الخبيث:
https://docs.nextdns.io/api-reference/profiles/settings · https://nextdns.io/

**الفجوة:** خارطتنا تعتمد قوائم التهديدات الجاهزة (§11) لكن لا توجد طبقة كشف لأسماء لم تُسجَّل
في أي قائمة بعد — وهي حال نطاقات DGA التي تولّدها البرمجيات الخبيثة (آلاف الأسماء العشوائية
يومياً، يسقط منها واحد حيّ فقط). البند غائب نصياً من الخارطة كلها (DGA/Domain Generation بلا نتائج).

**البند المقترح (P1 حماية، سيادي بالكامل):** مصنّف معجمي محلي يعمل دون أي اتصال خارجي
(عشوائية الأحرف/الإنتروبيا/نِسَب السواكن/أنماط n-gram على جذر النطاق)، يُفعَّل بمفتاح
`protection.dga_enabled` لكل ملف عميل، ويعمل بعد فشل مطابقة القوائم الدقيقة وقبل الـ-upstream،
مع سبب مستقل `dga_detected` في سجل الاستعلامات وعدّاد في `/metrics`، واستثناء بقوائم السماح القائمة.

**معايير القبول:** (1) اختبار corpus في CI دون شبكة: عيّنة نطاقات DGA لعائلات معروفة (ثابتة في
الاختبارات) بنسبة كشف ≥90% وبنسبة إنذار كاذب ≤0.1% على عيّنة نطاقات حميدة شائعة مثبتة؛
(2) نطاق مصنّف يُحجب بسبب معروض `dga_detected` منفصلاً عن أسباب القوائم في السجل والواجهة؛
(3) كلفة المسار الحار: ‏p99 إضافي ≤1ms لكل استعلام (Criterion، قبل الـ-upstream فقط)؛
(4) لا أي نداء شبكي خارجي في المسار (توافق ADR-006/الخصوصية) — النموذج/العتبات مُصدَّرة في بنية الخارطة.

## 17. تذكرة مراقبة #4 (2026-12-15) — تصميم بناء سلسلة الثقة الكاملة (Full Trust Chain)

**نطاق البند:** سدّ التحفظ الموثّق في اعتماد DNSSEC (محطة `71da649`): التحقق التشفيري من
الـRRSIG موجود، وبناء السلسلة من المرساة إلى المنطقة لم يُفعَّل بعد. لا كود في هذه التذكرة.

**الخوارزمية (RFC 4035 §5.2 + §5.3):**
1. نقطة البدء: مرساة ثقة مُهيّأة (DS digest أو DNSKEY مباشر للجذر/نطاق) — غيابها = رفض fail-closed
   كما هو معتمد حالياً؛ تحديث المراسي عند التدوير وفق RFC 5011، وتهيئة الجذر وفق RFC 8109.
2. لكل منطقة على مسار التفويض نزولاً: جلب DNSKEY المنطقة، التحقق أن DS الأب يغطي DNSKEY
   الابن (`DS::covers`)، والتحقق أن الـRRSIG على DNSKEY الابن موقّع بمفتاح مطابق للمرساة/الأب،
   ثم التحقق من DS الابن التالي بتوقيع الأب — حتى الوصول إلى منطقة النطاق المستعلم عنه،
   فيُتحقق من RRset الهدف بآخر DNSKEY موثوق في السلسلة (RFC 4035 §5.3.1–5.3.4).
3. الاستعلامات الوسيطة (DS/DNSKEY) تُصدر بـDO=1/CD=0 عبر طبقة نقل محايدة فوق مجمع الـ-upstreams
   الحالي (لا اعتماد على `DnssecDnsHandle` ما دام النقل مخصصاً)، مع ميزانية: أقصى طول سلسلة،
   وأقصى محاولات تحقق لكل استعلام (حماية KeyTrap ‏CVE-2023-50387: حدود عدد DNSKEYs وفشل التشفير).

**سياسات إلزامية:**
- **الانتهاء:** احترام نافذة RRSIG ‏(inception/expiration، RFC 1982) وTTL كل مكوّن؛ إعادة
  التحقق عند تقديم المخزَّن بدل الثقة العمياء (درس Blocky)؛ SHA-1 مرفوض إنشاءً/معاملةً كـinsecure
  عند وحده وفق RFC 9905.
- **OUT-OF-BAILIWICK:** لا تُستخدم بيانات خارج منطقة سلطة المُفوِّض في بناء السلسلة
  (RFC 4035 §3.2.2) — سجلات DS/DNSKEY من أقسام الإجابة/الإضافات خارج تفويضها تُتجاهل للتحقق
  ولا تُخزَّن كموثوقة (حماية تسميم الـ-cache، درس موجة GHSA ‏0.26.2).
- **NSEC/NSEC3:** الإثبات السلبي (NXDOMAIN/NODATA/wildcard) يُتحقق دلالياً لا وجودياً فقط:
  أقرب مُحيط (closest encloser) + غياب النوع، بحدود تكرارات NSEC3 (RFC 5155، توجيه RFC 9276)
  وحدّ عمل صارم (RFC 6840 §4.4/§5.2)؛ أي فجوة إثبات = رفض fail-closed.
- **الإلغاء:** DNSKEY بعلم revoke (RFC 4034 §2.1.1) لا يتحقق به أبداً؛ تدوير/إ helps المراسي
  وفق RFC 5011 (فترات انتظار، لا قبول فوري لمرساة جديدة غير مُهيّأة).

**معايير القبول المختبرية (شبكة-حرة، fixtures موقّعة ثابتة في CI):**
(1) سلسلة صحيحة كاملة (مرساة ← تفويضان ← RRset) تُقبل؛ (2) كسر توقيع في منتصف السلسلة،
DS مفقود عند تفويض، RRSIG منتهٍ، DNSKEY ملغى، حقن DS خارج السلطة، إثبات NSEC/NSEC3 فاسد —
كلٌّ منها يُرفض SERVFAIL مع عدّادسبب مصنّف في `/metrics` ولا يُخزَّن شيء؛ (3) مرساة غائبة
تُرفض كما اعتُمد سابقاً (لا انحدار للسلوك الحالي)؛ (4) الوضع المعطّل يبقى no-op كما هو؛
(5) كلفة السلسلة المخزَّنة الموثّقة تُعاد دون إعادة مشيٍ كامل قبل انتهاء TTL (Criterion، بلا انحدار صامت).

**المصادر الرسمية:** RFC 4033، و4034 (سجلات DNSSEC)، و4035 (الخوارزمية ‏§5.2–5.4)،
و5011 (تحديث المراسي)، و5155 (NSEC3)، و6840 (توضيحات)، و8109 (Priming)، و9276 (معاملات NSEC3)، و9905 (إبطال SHA-1):
https://www.rfc-editor.org/rfc/rfc4035.html

## 18. أمر مستخدم (2026-12-15) — جانب Sanad من MCP العام الموثوق (مستهلِك لا مالك بنية)

**حدود الملكية:** المعيار الموحّد وبوابة MCP والقناة والشهادة المركزية (mTLS على هاتف المستخدم)
يملكها Phone Server حصراً — لا تُعاد تصميمها هنا. Sanad يوفّر فقط سطح النواة/التطبيق المحلي
الذي تستهلكه البوابة، ويبقى loopback-only افتراضياً كما اعتُمد.

**ما يعرضه جانب Sanad (عبر إعادة توجيه سطح `sanad-mcp` الحالي لا API موازٍ جديد):**
- قراءة (L0): حالة الخدمة والنواة (محرك/VPN/فلترة/صحة upstream)، إحصاءات (QPS/كاش/فلتر)،
  سجلات منظمة محدودة ومقصوصة الخصوصية (أسباب إسقاط الحزم و`lastPacketError` من شريحة VPN)،
  أعطال قابلة للقراءة ونتائج فحوص من `diagnostic-engine` (OBSERVED/INFERRED/RECOMMENDED).
- تشغيل آمن (L1): ‏flush cache، إعادة تحميل قوائم، تشغيل تشخيصات/فحص upstream — بهوية mTLS
  موثّقة من البوابة وتدقيق كامل (actor/action/result) وrate-limit.
- تعديل مضبوط (L2): تغيير upstream/قواعد عبر معاينة ← تأكيد ← تنفيذ ← تحقق ← تراجع،
  بتدقيق كامل؛ ممنوع دائماً: تصدير أسرار/توكنات، تجاوز مصادقة، تعطيل التدقيق، وصول شبكي مفتوح.
- رفض آمن: هوية/شهادة غير موثّقة أو نطاق صلاحية ناقص أو حقل سرّي في الطلب/الرد = رفض مصنّف
  دون تنفيذ ودون أي كشف محتوى؛ وغياب البوابة لا يغيّر عمل DNS المحلي إطلاقاً (offline-first، ADR-006).

**ربط مع محطة التطبيق الأولي (شريحة VPN المعتمدة مشروطاً):** عقدا قبول يُستكملان بعدها:
(1) الحالة: عدّادات `responded/dropped` وأسباب الإسقاط ومحرك-مُهيّأ قابلة للقراءة خارجياً؛
(2) السجلات: أخطاء الحزم/المحرك المنظمة قابلة للاستعلام بحدّ ونافذة زمنية. لا تعارض مع دفعة
التضخيم الجارية — مهايئ البوابة دفعة لاحقة مجمّعة بعد محطتها، بلا لمس أي كود الآن.

**الأولوية ومعايير القبول:** ‏P1 بعد توفر مهايئ Phone Server واعتماد شريحة VPN. تُقبل عند:
عميل MCP تجريبي بشهادة اختبار يقرأ L0 بنجاح؛ ‏L1 مرفوض بلا نطاق صحيح ومقبول معه مع سجل تدقيق؛
شهادة مزوّرة/منتهية مرفوضة؛ اختبار مخطط يثبت غياب أي حقل سرّي في كل الردود؛
تشغيل DNS طبيعي كامل مع غياب البوابة.

## 19. قسم أساسي — طوارئ واستعادة من انقطاع/إعادة تشغيل (خصوصية Sanad)

يُفعَّل عند أي انقطاع أو إعادة تشغيل جلسة/بيئة. الترتيب إلزامي؛ لا تنفيذ قبل إتمام 1–2.

1. **جرد الجلسات والوكلاء:** تعداد القائدة وكل فرعية مشغولة/خاملة؛ تصنيف كلٍّ: عاملة،
   يتيمة (بلا مالك حي)، عالقة (بلا تقدم)، منتهية لم يُستلم تقريرها. إعادة ربط تنبيهات
   PR#1 + PR#2 والمراقبة من جلسة القيادة نفسها (waits جديدة باسمها) قبل أي دفعة.
2. **حالة محلية حرفية — بوابة التباعد:** ‏`git status/log` محلياً مقابل رأس الريموت/PR
   الحرفي (عبر أدوات المالك؛ `git fetch` المحلي ينهار في هذه البيئة فلا يُعتمد عليه).
   **ممنوع منعاً باتاً أي دفع على شجرة مختلطة/متباعدة قبل تصنيف كل تعديلة كتابةً:**
   `تضخيم خالص` (تُحفظ لدفعة التضخيم المجمّعة) / `أخرى` (تُسمّى: وثائق/auth/dnssec/doh/cache…) /
   `مهمل` (يُرمى بقائمة صريحة وسبب). لقطة مرجعية عند اعتماد هذا القسم: المحلي
   HEAD ‏`0f943a2` بملفات معدلة مختلطة (ci.yml، README، sanadd، validator، cache،
   access_control، engine، pipeline، doh_server، protocol، tls_config، dnssec + untracked)
   مقابل رأس PR#2 ‏`5de327db4f` — تُستكمل القائمة حرفياً من `git status` لحظة الاستعادة.
3. **صحة الخدمات المحلية:** فحص مرتب (قرص/ذاكرة/خدمات المالك) وإعادة تشغيل مرتبة بأدوات
   المالك عند اللزوم فقط؛ الثقيل يبقى على GitHub Actions (قاعدة §0 لا تتغير بالطوارئ).
4. **CI من رأس الريموت الحرفي فقط:** يُتحقق من الجولة التابعة للـSHA الحرفي على الريموت
   ويُنتظر اكتمالها قبل أي اعتماد؛ انضباط «دفعة مجمّعة واحدة» يبقى كما هو.
5. **الأسرار:** مراجع سرية فقط (اسم متغير/أداة) في كل سجل وتقرير وcommit — ممنوع أي قيمة
   حرفية؛ أي سرّ ظهر حرفياً يُعامل كحادث: تدوير فوري + إزالة من التاريخ قبل أي دفع.
6. **تصعيد العوائق:** أي عائق >30 دقيقة بلا مالك متحرك يُصعّد للمراقبة بتذكرة محددة
   (مهمة + SHA متوقع + ما يلزم حله) — لا انتظار صامت.
7. **التحقق من Artifacts:** بأرقام Run حرفياً وبصمات sha256 كاملة (لا بادئات فقط عند توفر
   الصفحة كاملة) + الأحجام وحالة الانتهاء، مطابقة لإشعار المحطة قبل الاعتماد.
8. **سلسلة بدائل النماذج عند تعطل جلسة:** إعادة إطلاق فورية بلا سؤال المستخدم: نفس العائلة
   أولاً (متغير/جلسة جديدة من النموذج نفسه) ثم السلسلة المعتمدة — Muse Ember ←
   DeepSeek Flash 4.1 ← Nemotron 3 Ultra؛ ولا تُقاطَع جلسة سليمة مشغولة لمجرد التبديل.

**معايير قبول هذا القسم (تقرير استعادة واحد لكل واقعة):** (أ) جدول جرد الجلسات والتصنيف
مكتمل وموقّع؛ (ب) قائمة تصنيف كل تعديلة (تضخيم خالص/أخرى/مهمل) قبل أول commit لاحق —
أي commit قبلها مرفوض في المراجعة؛ (ج) دليل إعادة ربط تنبيهات PR#1+#2 من القائدة؛
(د) مطابقة sha256/أرقام Run للأArtifacts المعتمدة حرفياً؛ (ه) صفر قيم سرية في التقرير.
إتمام الاستعادة ≤30 دقيقة من عودة البيئة، وإلا تذكرة تصعيد (بند 6).

## 20. أمر مستخدم (2026-12-15) — درع الأسرة: جانب Sanad كمورّد نواة وتطبيق (لا مالك منتج)

**الملكية:** ‏AURES يملك Blueprint المنتج الشامل، وPhone Server يملك Hub والشهادة المركزية
(§18). Sanad يورّد Rust Core + تطبيق Android وفق العقود أدناه فقط؛ اشتراك النواة مع بقية
المشاريع عبر الواجهات القائمة (JNI + ‏`sanad-mcp`) — ممنوع أي واجهة موازية أو إعادة تصميم للبنية هنا.

**جرد حالي مقابل مبادئ الهدوء والشفافية (تعارضات مثبتة، تُغلق بمحطة التطبيق الأولي):**
1. زرا تشغيل منفصلان (محرك/VPN) بحالات قد تتناقض — ضد «حالة واحدة واضحة» (موثّق §12).
2. أزرار TODO معروضة للمستخدم (Import/Export/Filter/Clear) وJNI قواعد/قوائم يعيد نجاحاً كاذباً —
   ضد الثقة: النجاح الكاذب أخطر من الغياب الصريح.
3. لا تفسير حجب: السجل بلا سبب/قاعدة/مالك سياسة/انتهاء (JNI بلا reason/filter) — ضد Explainable.
4. أخطاء Snackbar خاماً إنجليزية بلا مستويات أو تجميع أو ساعات هدوء — ضد Quiet Notifications.
5. لا Capability Discovery إطلاقاً: لا بيان لما يدعمه الجهاز/الوضع قبل وعود الواجهة.
6. لا بحث موحّد ولا Quick Actions؛ أقسام مبعثرة بلا ترتيب «الرئيسية أولاً بالحالة».

**العقود المُدمجة (عقود قبول في محطة التطبيق الأولي الجارية، فوق رأس الريموت حصراً):**
- **Family Health صادق:** بطاقات حالة فقط (محرك DNS، VPN بحدود شريحته المعلنة، سياسات
  محلية/موقّعة من Hub عند توفرها — قبلها وسم «محلي فقط» لا مزامنة وهمية، آخر فحص حماية ناجح).
  لا «درجة صحة» عددية مختلقة قبل اكتمال مدخلاتها الحقيقية.
- **Why Is It Blocked:** لكل محجوب: السبب + القاعدة/القائمة المطابقة + مالك السياسة + الانتهاء
  (جدول/إيقاف مؤقت) + أفعال (سماح مرة/دائم بتأكيد، إبلاغ خطأ). يعتمد على إثراء السجل (§12 ‏P0-5).
- **Quick Actions ≤8 عاملة حصراً** (حماية تشغيل/إيقاف، إيقاف مؤقت بمؤقّت، مسح كاش، تحديث قوائم،
  تشخيص، فتح السجل، تصدير) — أي إجراء غير منفذ يُحذف من السطح لا يُترك ميتاً.
- **Capability Discovery بصراحة القيود:** تقرير قدرات عند البدء (VPN متاح، Always-On بيد
  المستخدم لا يُفرض، Usage Access اختياري يُطلب عند الحاجة بسبب ظاهر، DeviceOwner/الوضع المدير
  وحده يعد بضمانات أقوى، حدود الشريحة IPv4/UDP53) — والواجهة تخفي/تعطّل غير المدعوم بسبب مكتوب.
- **Notification Intelligence + دورة أوامر:** مستويات Critical/Action/Info/Digest مع تجميع
  وهدوء وتأجيل (لا إشعار لكل نطاق)؛ وكل أمر تحكم يُعرض بحالته:
  Created→Authorized→Queued→Delivered→Applied→Acknowledged (+Failed/Expired/Rejected/
  Offline-Pending/Rolled-Back) — نجاح الإرسال لا يُعرض كنجاح تنفيذ.

**الأولوية والقبول:** ‏P1 ضمن محطة التطبيق الأولي (Health v0 + ‏Why-Blocked أساسي + قدرات ثابتة)
وتكتمل مزامنة السياسة الموقّعة ودورة أوامر Hub بعد بوابة §18. تُقبل عند: صفر أزرار ميتة/نجاح كاذب
(مسح TODO في الواجهات = 0)، بطاقة Health مطابقة لحالة المحرك فعلياً في اختبار قطع المحرك،
سبب الحجب ظاهر من السجل، كل capability غير مدعومة معلنة بسبب، وإشعارات مجمّعة بمستوياتها في اختبار.

## 21. تشاور مركزي (2026-12-15) — مرسِل تقارير عنق الزجاجة من جانب Sanad (P2)

**الملكية:** المجمّع المركزي وإزالة التكرار والتجميع والعتبات يملكها Phone Server؛
Sanad مورّد ميتاداتا فقط. أي فرز/إحالة آلي من المراقبة مقبول، وأي إصلاح يمرّ حصراً
بدفعات القيادة وبوابات PR#2 المعتادة — لا دمج/نشر آلي من تقرير وحده أبداً.

**قرار اعتماد (2026-12-15):** اعتمد المستخدم الحل المركزي للتقارير (مجمّع Phone Server)
معياراً نافذاً، وتذكرتنا هنا مواءمة تنفيذية معه لا إعادة نظر في أصله. عند نشر مخطط Phone
المركزي تُواءَم نسخة Sanad (`diagnostic-engine` لتواقيع الأعطال وتصنيفاتها، و`sanad-mcp`
لأحداث التدقيق والنتائج) معه مهايئَ ربطٍ فقط دون تغيير بوابات PR#2/التطبيق الأولي.
**قاعدة وراثة ذرية:** كل مشروع مستقبلي يرث هذا الحل المركزي تلقائياً عند إنشائه (مرسِل
خفيف بمفتاح إيقاف وميتاداتا فقط) ما لم يسجّل مالكه استثناءً صريحاً بسبب موثّق؛ وحدود
الأتمتة أعلاه (فرز/إحالة آليان، إصلاح ببوابات المشروع فقط) تنتقل معه كما هي.

**القائم القابل لإعادة الاستخدام (جرد 2026-12-15):**
- ‏`diagnostic-engine` (~3,100 سطر): نموذج `Finding` كامل (severity/confidence/evidence/
  recommendation/occurrence/priority) + analyzer/collector/engine/repository — مصدر تواقيع الأعطال.
- ‏`sanad-mcp` (~1,080 سطر): JSON-RPC محلي (STDIO) بأوامر stats/findings/diagnostics،
  و`AuditLogger` (احتفاظ 30 يوماً/10k) وauth/rate-limit — قناة محلية موجودة لا تُستبدل.
- النواة: عدّادات ذرّية (استعلامات/حجب/كاش/upstream/dnssec + أخطاؤها) وزمن لكل استعلام
  (`elapsed` + مجموع `total_latency_ms`) — لكن بلا histogram/p95 بعد؛ وAndroid بعدّادات
  حزم VPN (مستجيبة/مسقَطة بأسباب) وسجلّات JSON-line.

**تصميم مرسِل Sanad الخفيف (P2، بعد التطبيق الأولي وبوابة §18):**
- **مبدأ التجميع لا البث:** لقطة عدّادات + histograms ثابتة الدلاء (p50/p95/max) كل نافذة
  (افتراضياً 5 دقائق خادمياً/15 دقيقة أندرويد عبر WorkManager بقيد بطارية وشحن) — لا حدث لكل استعلام.
- **مهام مقاسة:** ‏`dns_query`، ‏`vpn_packet`، ‏`upstream`، ‏`dnssec_validate`، ‏`tls_handshake`(DoH/DoT)،
  ‏`auth`، ‏`filter_update`، ‏`diagnostics` — كلٌّ بعدّادات + أزمنة دلائية + أكواد خطأ مصنّفة من
  تعداد ثابت (رفض ANY/تجاوز معلّقة، فشل upstream/DNSSEC، إسقاط حزمة بسبب…) + عمق طوابير
  (معلّقة لكل شبكة فرعية، اتصالات DoQ/TCP) — بلا نطاقات/IP/محتويات/أسرار إطلاقاً.
- **تكلفة مقيدة:** المسار الحار يلمس عدّاداً ذرياً فقط، وتعطيل المرسِل فرعُ علم واحد
  (لا أثر على DNS عند الإيقاف)؛ لقطة JNI واحدة لكل نافذة لا لكل استعلام.
- **مفتاح وخصوصية:** إعداد `telemetry.enabled` **معطّل افتراضياً** (ADR-006 سيادي) مع شاشة
  بيان واضحة: يُرسَل (نوع مهمة/دلاء زمن/أكواد خطأ/عمق/إصدار) ولا يُرسَل أبداً
  (محتوى/نطاقات/عناوين/أسرار)، وكيف يُوقف. التخزين وسيط مشفر محلي، والإرسال عبر قناة §18 ‏mTLS فقط.

**احتياجات المخطط المركزي من جهة Sanad:** معرّف أداة ثابت (`sanad-dns`)، إصدار بناء،
نافذة زمنية، تعداد (task,error-signature) ثابت ومتغيّر بنسخ المخطط، دلاء histogram المعلنة
لإعادة حساب p95 مركزياً، وبصمة إزالة تكرار (أداة+مهمة+توقيع خطأ+نافذة إصدار) كما صممها المركز.
حدود الأتمتة: فرز وتصنيف عنق زجاجة وإحالة للبحث آلياً؛ الإصلاح البشري عبر الدفعات والبوابات فقط.

**معايير القبول:** ‏(1) تقرير نافذة واحد يطابق مجموعات النواة الداخلية حرفياً في اختبار مختبر؛
(2) بلا أي حقل نطاق/IP/سر في مخطط الحمولة (اختبار مخطط آلي)؛ (3) فرق أداء التشغيل/الإيقاف
على المسار الحار ‏≤2% ‏(Criterion) وميزانية بطارية §12 دون تغيير مع التشغيل؛
(4) الإيقاف من الإعداد يوقف الإرسال فوراً ولا يمسّ الخدمة؛ (5) لا إرسال دون قناة §18 موثّقة.

## 22. عاجل (2026-12-15) — قائمة تحقق انهيار التطبيق الأولي عند أول إطلاق (أرشيف CI ‏49520634683)

**الواقعة:** المستخدم بلّغ انهيار التطبيق فور التشغيل؛ القيادة شخّصت لغوياً بالأدلة أن APK
متعدد الـdex (Compose) والمكتبات الأصلية arm64 حاضرة. ‏Release v1.0.0 موقوف من المراقبة
حتى التحقق. هذه القائمة بحثية/توثيقية للقيادة والمراقبة — لا كود ولا بناء في جلستي.

**أ) تجميد الأدلة قبل أي إصلاح:** بصمة APK الداخلي الحرفية (sha256 ‏`bc67d0ce…` من إشعار
المحطة، تُستكمل كاملة من صفحة الـrun)، طراز الجهاز وإصدار Android/API، طريقة التثبيت،
خطوات الوصول للانهيار بالزمن، ولقطة/فيديو قصير إن أمكن. أي APK آخر لا يصلح دليلاً.

**ب) إعادة إنتاج نظيفة:** إلغاء تثبيت النسخ السابقة، تثبيت (أ) حرفياً، أول إطلاق ببيانات
ممسوحة، ثم تمرير الإذنات بالترتيب (إشعارات Android 13+، موافقة VPN، ثم أي طلب لاحق)
مع تسجيل مرحلة الانهيار بدقة: ‏Application ‏onCreate / تحميل مكتبة native / الشاشة
الرئيسية / حوار VPN.

**ج) التقاط logcat (تعليمات المستخدم عند الحاجة):** من حاسوب بـadb:
`adb logcat -c` ← إطلاق التطبيق ← `adb logcat -d` وحفظ المخرج كاملاً؛ المطلوب إرساله:
كتلة ‏`FATAL EXCEPTION` مع الـpid وسلسلة ‏`Caused by` كاملة وأرقام الأسطر. بديل على الجهاز
نفسه: تطبيق قارئ سجلات يصدّر النص ذاته. بلا Logcat لا تشخيص مؤكد — التخمين اللغوي وحده لا يكفي.

**د) فروع تشخيص مرتبة بالأدلة لا بالتخمين:** ‏`UnsatisfiedLinkError` ← حزم/JNI/ABI؛
‏`ClassNotFound/VerifyError` ← dex/ClassLoader؛ ‏`Resources$NotFound` ← ثيم/موارد؛
‏`SecurityException` ← إذن/نوع خدمة مقدمة؛ انهيار native (SIGSEGV) ← تتبع مكتبة وسببها في الـlog.

**هـ) بوابة اعتماد البناء المُصلح:** إعادة إنتاج الانهيار على تثبيت نظيف ثم اختفاؤه بالبناء
الجديد؛ ‏3 إطلاقات باردة متتالية بلا أي ‏FATAL في logcat؛ الوصول للرئيسية بحالة محرك صادقة؛
تدفق إذن VPN يكتمل أو يُرفض بسلام؛ اختبار انحدار آلي لمسار البدء في CI؛ خضرة كاملة وبصمات كاملة.

**و) بوابة Release v1.0.0 (تبقى موقوفة حتى هـ):** اختبار على جهاز المستخدم الحقيقي لا CI فقط،
بتوقيع إصدار (لا مفتاح CI debug)، مع مسار ترقية من بناء debug وخطة تراجع، وحدود الشريحة
المعروفة موثّقة، وقائمة دخان موقّعة في إشعار المحطة.

## 23. أمر مستخدم عبر المراقبة (2026-12-16) — مواصفات جولة ما بعد (أ) وتجهيز Release (بحثية، بلا تنفيذ مني)

**بوابة التفعيل:** لا تُطلق هذه الجولة إلا بعد سطر التقاط الانهيار وحكمي H1/H2/H3 على البصمة
المجمدة `696badae…`. ‏PR#2 يبقى Draft حتى اختبار المستخدم؛ ولا تنفيذ مباشر من جلسة البحث.
تُتحقق كل دفعة حرفياً وتُعاد العيوب فوراً؛ إغلاقات المحطات للمراقبة بسطر دليل (كوميت/بناء) فقط.

### الترتيب الملزم (لا قفزات)
1. **(أ) أولاً:** إصلاح الانهيار المثبت بالسجل + اختبار بدء بارد + دليل جهاز (3 إطلاقات نظيفة).
2. **التحسين الأعلى أثراً — تمرير غير-DNS:** الشريحة الحالية تسقط TCP/IPv6/غير-53 فتقطع إنترنت
   الجهاز عملياً؛ القبول: ويب وتطبيقا يعملان مع الحماية مفعّلة، وDNS يُرشّح، عبر مقبس TUN حقيقي
   بمقابس `protect()` (لا كتابة عكسية وهمية) مع عدّادات تمرير/إسقاط صريحة وحدود شريحة موثقة.
3. **ميزات جديدة مرتبة:** ‏(أ) إكمال عقود §20 (Family Health صادق + Why-Blocked بسبب/مالك/انتهاء)؛
   (ب) واجهة قوائم فلاتر حقيقية (عدّادات، تحديث الآن بتقدم، إضافة URL بحوار تحقق) بدل «غير مدعوم»؛
   (ج) `values-ar` كاملة + تحقق RTL/خط عربي بصرياً؛ (د) فحص الردود CNAME/IP (§11)؛
   (هـ) ‏Prometheus `/metrics`؛ ‏(و) Teleporter تصدير/استيراد. كل بند بدفعته وبوابته كالمعتاد.
4. **تجهيز Release (لا نشر):** توقيع إصدار بمراجع سرية فقط، ترقية من debug موثقة،
   ملاحظات إصدار، بصمتا sha256 كاملتان، قائمة دخان جهاز — والنشر نفسه ببطاقة قرار مستخدم منفصلة.

### دراسة الواجهة شاشة بشاشة (هوية DESIGN_SPEC: Neo-Industrial داكنة، عربي RTL أولاً)
- **التمهيد/الأذونات:** لماذا VPN؟ ماذا عند الموافقة/الرفض؟ إذن واحد عند حاجته بسبب واضح (§20).
  قبول: رفض أي إذن لا يعطّل الوصول لحالة صادقة «الحماية متوقفة» بلا انهيار.
- **الرئيسية (الأبهرة أولاً):** بطاقة حالة حماية واحدة عملاقة (مفعّلة/متوقفة بسبب) + Family Health
  (محرك/VPN/سياسة محلية-موقعة/آخر فحص) + مؤشرات QPS/محجوب/كاش بشرائح زمنية + ‏Quick Actions ≤8.
  قبول: فهم الحالة في ≤3 ثوانٍ بمقياس مستخدم؛ صفر زر ميت.
- **سجل الاستعلامات:** بحث + رقائق حالة/سبب، صف يفتح تفاصيل (نوع/RCODE/زمن/قاعدة/مالك/انتهاء)
  وأفعال سماح/حجب بلمسة، وحالات فارغة مفسّرة. قبول: حجب من الصف بنقرتين مع إقرار فوري.
- **القواعد/القوائم:** محولات بقوائم حقيقية، إضافة بحوار تحقق فوري، مفتاح تفعيل، عداد قواعد،
  «حدّث الآن» بتقدم، وبانر «يُطبق بعد إعادة تشغيل الحماية» حيث يلزم — لا نجاح كاذب أبداً.
- **الإعدادات/DNS:** كل مفتاح مربوط فعلياً بالمحرك (تطبيق ← تأكيد/تراجع)، صحة upstream مرئية،
  وتبديل فاتح/داكن/نظام برموز الهوية نفسها. قبول: تغيير upstream ينعكس باستعلام حقيقي دون إعادة تشغيل.
- **التشخيص/حول:** نسخة وبصمة بناء، تشغيل فحص ينتج بطاقات findings بأدلة وروابط إصلاح عاملة.

**قائمة تحقق كل دفعة (تُرفق بإشعار المحطة):** ‏SHA + جولة خضراء كاملة + بصمات كاملة؛
صفر TODO ظاهرة (grep واجهات = 0)؛ لقطات LTR/RTL عند تغيّر بصري؛ ميزانية §12 (حجم/بطارية/بدء)؛
وحدود معلنة بلا ادعاء جهازي زائف. أي نقص = إعادة فورية بعيوب محددة.

## 24. جولة تنفيذية — الدفعة الأولى: تكافؤ AdGuard وتشديد تحقق الكونفيغ (مواصفات بحثية، إطلاقها بعد ثبات الإقلاع)

**حكم التقاط الانهيار (2026-12-16):** ‏NOT VERIFIED للفئة H1/H2/H3. الالتقاط المنفّذ عبر
مسار diag أعطى crash=0/main بلا أي marker و`pidof`=1 — وهي مجموعة مقبوضة بنافذة
مفلترة/مدوّرة لا إثبات غياب، ومسار `adb_shell` غير مقترن بعد. لا فئة تُحسم حتى التقاط
shell-uid2000 فعلي (مقترن أو Shizuku ممنوح) في نفس دورة الإطلاق. ‏PR#2 مجمّد بلا نشر.

**الدفعة الأولى (تُطلق فقط بعد حكم (أ) وثبات الإقلاع — بمهارة مسمّاة في الدفعة، دفعات مجمّعة):**
1. ‏**حارس ربط/توكن:** الـvalidator يرفض أي `listen` غير-loopback بلا `api_token` (إغلاق بقية
   P0-2 المسجلة) مع اختبار قبول/رفض صريحين وعدم كسر الكونفيغات الحالية العاملة.
2. **تقرير مفاتيح غير معروفة:** فحص صارم يُبلّغ بالمفاتيح المجهولة/الأخطاء الإملائية في الأقسام
   الحرجة (dns/filtering/http) بدل تجاهلها الصامت؛ والتشغيل بكونفيغ ناقص حرج يُرفض برسالة موضعية.
3. **بوابة `schema_version`:** قبول نسخ AdGuard المعروفة (حتى 34) عبر خريطة هجرة موثقة، ورفض
   الأحدث برسالة واضحة؛ و`sanad-migrate` ينتج تقرير اختلاف لكل حقل مستورد/مُسقَط.
4. **تحقق upstream (تكافؤ 1.0.2):** مهلة مصافحة إلزامية >0 لكل upstream مشفّر، فصل
   bootstrap/fallback مع تحقق عناوين، وكشف التكرار — باختبارات لكل قاعدة.
5. **تحقق TLS عند الإقلاع:** تطابق زوج شهادة/مفتاح وصلاحية تواريخ قبل الربط، وفشل واضح مصنّف
   بدل فشل ربط غامض لاحقاً.
**قبول الدفعة:** اختبارات وحدة مسمّاة لكل قاعدة خضراء في CI + أمثلة YAML صالحة/فاسدة برموز خروج
مختلفة (0/2) + صفر تغيير سلوك للكونفيغات الحالية + بصمات كاملة.

**التسلسل بعد الدفعة الأولى:** التحسين الأعلى أثراً (تمرير غير-DNS) ثم بنود §20 ثم
قوائم الفلاتر الحقيقية ثم `values-ar` ثم Prometheus/Teleporter/فحص الردود — لكلٍّ دفعة مجمّعة
بمهارة مسمّاة، وخضرة سحابية حرفية، واختبارات مسمّاة، ودراسة واجهة بعد ثبات الإقلاع بدليل
قبل/بعد محفوظ أو ‏NOT VERIFIED صريح حيث لا إثبات جهاز. ‏Release/ترقية نسخة ممنوعة حتى حكم (أ)
وبوابة المستخدم كما هما.

## 25. ميثاق الدورة الدائمة بين الجلستين (أمر مستخدم عبر المراقبة 2026-12-16 — تفعيله بعد المهمة الجارية)

**التفعيل بلا مقاطعة:** تسري هذه الحلقة بعد المهمة الجارية وبواباتها المرسلة (ومنها حكم (أ) أدناه)،
فلا يُقاطَع أمر قائم ولا تُعاد تسمية بوابات مجمدة. إحالات §2/§8/§8.8 هنا هي لميثاق الدورة
الخارجي كما ورد في الأمر، لا لأقسام هذه الخارطة التي تحمل الأرقام نفسها بمعانٍ أخرى (§2 مصفوفة
منافسين، §8 خارطة مراحل).

### الحلقة (بلا انتظار تذاكر مراقبة لكل خطوة)
بحث (§25 جبهات ومعايير) ← تمرير مباشر للجلسة التنفيذية للمشروع نفسه بلا وسيط مراقبة ←
تنفيذ بدفعات مجمّعة مع اقتراحات التنفيذ (انحرافات/تحسينات/اكتشافات) تعود للبحث ← تحقق بحثي
حرفي (CI/اختبارات/لقطات/فحوص) وإغلاق أو إعادة بقائمة عيوب ← عند كل إغلاق يُسحب البند التالي
من الخارطة ذاتياً. للمراقبة سطر محطة واحد بدليل حرفي عند إغلاق معلَم فقط؛ وتدخلها استثنائي
عند الخمول/الخلاف/العائق.

### حدود التوقف الإلزامي (§8.8 كما وردت)
ميزة غير مدرجة بخارطة: اقتراح موثّق وبطاقة مستخدم قبل أي تنفيذ. إطلاق/نشر، توقيع إصدار، حذف،
تكلفة، تغيير سياسة أمنية: توقف إلزامي وبطاقة قرار مستخدم. البوابات المجمدة قائمة بذاتها:
‏PR#2 Draft عند `e20c66e8`، ولا دمج/Release/‏bumps/‏changelog قبل إغلاق (أ) بدليل الجهاز
وثبات الإقلاع وبطاقة المستخدم.

### تعدد الوكلاء (بلا أسماء وهمية)
تُوزَّع كل دفعة على وكلاء متخصصين يُنشأون لكل مهمة بمهارة مسمّاة محمّلة فعلياً (بحث/تصميم/
تنفيذ/اختبار/مراجعة أمنية مستقلة…)، والمراجعة المستقلة بـ`ownWork` وبنموذج مراجعة معلن.
كل تقرير محطة يسمّي: كل وكيل بدوره ونموذجه ومهارته المحمّلة فعلياً؛ غياب التسمية أو اسم بلا
إنشاء فعلي = عيب يُعاد به البند. عند فشل/حدّ جلسة يُعاد إطلاق الناتج نفسه فوراً بسلسلة النماذج
الثابتة في §0 (‏Muse Ember ← DeepSeek Flash ← Nemotron Ultra) بلا سؤال المستخدم وبلا
مقاطعة جلسة صحية مشغولة.

### جبهات Sanad الخاصة الآن (بالترتيب الملزم)
1. **إغلاق حكم الانهيار H1/H2/H3 أولاً:** الحكم الحالي NOT VERIFIED/insufficient-evidence
   (§24)؛ لا فئة ولا إصلاح قبل التقاط shell-uid2000 فعلي في دورة الإطلاق على البصمة المجمدة
   `696badae…`. قبول الإغلاق: فئة مثبتة بالعلامات المحددة مسبقاً + 3 إطلاقات باردة نظيفة —
   مهارة: ‏`mobile-android` + ‏`testing`؛ أداة: التقاط الجهاز الحرفي ثم CI.
2. **فجوات تكافؤ الفلترة/التحقق الموثقة:** دفعة §24 الأولى كما هي (حارس غير-loopback-بلا-توكن،
   مفاتيح مجهولة، `schema_version` حتى 34، تحقق upstream، تحقق TLS) — لا تُطلق قبل (1).
   مهارة: ‏`rust` + ‏`testing`؛ قبول: اختبارات مسمّاة لكل قاعدة + YAML صالح/فاسد (0/2) + بصمات كاملة.
3. **ثغرات أمنية (تضخيم/تسريب):** جبهة فحص لا ادعاءات مسبقة — إعادة تحقق خط الأساس المعتمد
   (رفض ANY، سقف per-subnet، قصّ UDP) وبند دمج الطلبات المفتوح، وفحص تسريب أسرار/توكنات في
   سجلات وأرتيفاكتات، وحراس الربط المتبقون من P0-2. مهارة: ‏`security-audit` + مراجعة مستقلة
   ‏`ownWork` معلنة النموذج؛ قبول: كل نتيجة بخطورة/موضع/إصلاح أو «لا نتيجة في النطاق المفحوص» حرفياً.
4. **تجربة/مظهر التطبيق بعد استقرار الإقلاع فقط:** دراسة §23 شاشة بشاشة بمعيار مبهر
   (حالة واحدة صادقة، صفر زر ميت، عربي RTL) بدليل قبل/بعد محفوظ أو NOT VERIFIED صريح حيث لا
   إثبات جهاز. مهارة: ‏`mobile-android` (+ ‏`web-frontend` للويب)؛ قبول: لقطات LTR/RTL + ميزانية §12.
ثم تُسحب البنود التالية من §23 ذاتياً بالترتيب المعلن (تمرير غير-DNS ← عقود §20 ← قوائم الفلاتر
← ‏`values-ar` ← ‏Prometheus/Teleporter/فحص الردود)، وكل جبهة عامة لاحقة من (1) — ميزات جديدة
جديرة بالدعم، ثغرات/دَين، تحسين قائم، تجربة، مظهر — بمواصفات ومعايير قبول وقوائم تحقق (§8)
تُوثَّق هنا قبل تمريرها، وأي ميزة غير مدرجة تتوقف عند بطاقة المستخدم.

## 26. إغلاق فحص الجبهة الثالثة (أمني قرائي) + مواصفات طابور الإصلاح وحكم مزامنة الوثائق (2026-12-16)

**حكم البحث: تُغلق محطة «الفحص» للجبهة الثالثة فقط؛ نتائجها F1–F9 بنود مفتوحة في الطابور أدناه
ولا تُغلق بأي إصلاح بعد.** الفاحص: وكيل مستقل ‏`ownWork` ‏`ses_d826e7ac1ffe38puAtFBEeab2T`،
نموذج معلن `opencode/muse-ember-1.1-free`، مهارة `security-audit` محمّلة فعلياً بأداة المهارة
في مطلع المهمة، قرائي عند `e20c66e8` بلا كتابات/دفع. تحققي الحرفي المستقل (جلب خام عند الرأس
نفسه): ‏F3 مطابق في `sanad-mcp/src/auth.rs:64` ‏(`warn!("Invalid token: {}", token)`) مع تقاطع
فحص القيادة؛ ‏F9 مطابق في غياب أي رفض غير-loopback-بلا-توكن داخل `validator.rs:402-435`؛
‏F4 مطابق (`Session` يشتق Serialize وحقله `token` في `auth.rs:19-25`)؛ ‏F1 مطابق في مسار
`sanad-android/src/lib.rs:172-187` إلى `engine.process` بلا حارس ANY ظاهر؛ ‏F2 مطابق في تعريف
`queries_per_sec/burst` (افتراضيان 1000/2000) وفحص عدم-الصفر فقط. النطاقات السلبية الصريحة
و«لم يُبلَغ بالأدلة» (محتويات الأرتيفاكتات، نصوص سير الجولات، أي سلوك حي، كونفيغات مشغّل،
مسارات Android الزمنية) مسجلة كما كتبها الفاحص ولا تُرفَع إلى نفي عام. التقرير بلا أي قيمة
سرّية حرفية. أساس التضخيم المعتمد أعاد الفاحص تأكيده على الخمسة نقلات (ANY/سقف per-subnet/
قص UDP) مع غياب دمج الطلبات المتزامنة خارج ‏stale ‏single-flight كبند متبقٍّ معروف.

### حكم انحراف الوثائق: مزامنة وثائق مستقلة قبل أي دفعة كود منفّذة
الواقع المتحقق: ‏ROADMAP عند ‏`e20c66e8` ‏382 سطراً ينتهي عند §16؛ ‏§17–§25 (وهذا §26) محلياً
فقط. **الحكم: محطة مزامنة وثائق واحدة (Batch 0) قبل الدفعة الكودية الأولى، لا إرجاء حتى أول
دفعة منفّذة** — فالحلقة تسحب البنود من الخارطة ذاتياً بأدلة قابلة للتحقق عند الرأس البعيد،
والبقاء محلياً فقط يجعل المواصفات غير قابلة للسحب ولا للتدقيق عند الرأس. Batch 0 وثائق فقط:
تصنيف §19 الحرفي أولاً (تُستثنى كل التعديلات الكودية المختلطة المحلية من الـ-stage)، يُدفع
‏`docs/ROADMAP.md` وحده بدليل ‏diff-stat (ملف واحد)، ثم تحقق: عدد أسطر/بصمة الرأس البعيد
مطابق للنسخة المحلية المقصودة حرفياً + SHA الكوميت + حالة CI لتلك الجولة. ‏Batch 0 **لا يُطلق
أي مواصفة تنفيذية** ولا يمس بوابات الجبهات؛ شحنها مع أول دفعة مرفوض لهذا السبب التوثيقي.

### طابور الإصلاح الموصّف (لا إطلاق قبل مواصفاته هذه، وكل دفعة بتقرير وكلاء مسمّى فعلياً)
- **بوابة G1 الحاكمة لدفعات الكود كلها:** إغلاق الجبهة 1 (حكم H بدلائل التقاط + ثبات إقلاع:
  3 إطلاقات باردة نظيفة). لا دفعة كود قبل G1؛ ‏Batch 0 الوثائقي وحده مستثنى لأنه لا ينفّذ مواصفة.
- **Batch 1 = الجبهة 2 (§24) وبداخلها F9 حرفياً بندها 1:** رفض أي `listen` غير-loopback بلا
  توكن في `validate_http`. قبول موسّع بـF9: غير-loopback بلا توكن يُرفض برسالة موضعية؛ ‏loopback
  بلا توكن يبقى مقبولاً (افتراضي آمن قائم)؛ غير-loopback بتوكن ≥16 مقبول؛ توكن قصير-حاضر يبقى
  مرفوضاً. مهارة `rust`+`testing` + مراجعة أمنية مستقلة `ownWork` معلنة النموذج في التقرير.
- **Batch 2a إخفاءات التعرض (بعد Batch 1):** بالترتيب F3 ‏(إزالة طبع قيمة التوكن في
  `auth.rs:64`؛ قبول: السطر بلا قيمة/بلا إقحام توكن + grep إقحام=0 + اختبارات auth خضراء) ثم
  F5 ‏(حجب `http.api_token` عن رد GET config؛ قبول: الرد بلا توكن ولا طوله، وتحديث بقيمة
  مقنّعة/غائبة يحفظ التوكن المخزن — اختبار حفظ صريح) ثم F4 ‏(إزالة `token` من تسلسل `Session`
  المُرجع بقائمة التوكنات؛ قبول: JSON الرد بلا مفتاح/قيمة توكن باختبار، وتوثيق حد الثقة ‏stdio
  المحلي كما هو بلا توسيع نطاق). مهارة `security-audit`+`rust`+`testing`.
- **Batch 2b إنفاذ الكونفيغ الكاذب (بعد 2a):** ‏F2 إنفاذ `queries_per_sec/burst` فعلياً في مسار
  المحرك قبل الـ-upstream (.bucket حتمي بساعة محقونة لاختبار حتمي، وعدّاد رفض/إسقاط صريح) —
  قبول: تجاوز الحد المهيأ يُرفض/يُسقط ويُعَدّ، دون الحد يمر بلا تغيير، و`0` يبقى مرفوضاً
  بالvalidator. بقية متبقية من الفحص تُسوّى هنا أيضاً: **C0 دمج الطلبات المتزامنة** للـmisses
  (قبول: استعلامات متزامنة متماثلة = upstream واحد، كما في اختبار stale الثماني القائم).
  مهارة `rust`+`testing` (+`performance` عند أي قياس مدّعى).
- **Batch 2c مدخل Android (بعد G1 وبدليل دخان جهازي عند توفره):** ‏F1 تطبيق فحص ANY مركزياً في
  `dns-engine::process` (مصدر قرار وحيد يرثه مدخل Android وكل مستدعٍ مباشر، مع بقاء حارس
  النقلات دفاعاً ثانياً) وتطبيق سقف pending على المدخل نفسه — قبول: حزمة ANY عبر مدخل Android
  تُرفض/تُسقط وتُعَدّ بلا أي upstream، وغير-ANY بلا تغيير، وبفحص جهازي لاحق منوّر لا ادعاء قبله.
  مهارة `rust`+`mobile-android`+`testing`.
- **Batch 3 نظافة/سياسة (ببطاقات §8.8 حيث يلزم):** ‏F7 إزالة كلمات مرور التوقيع المضمّنة الاحتياطية
  ومنع سقوط Release إلى ‏debug.keystore — **إطلاقه مشروط ببطاقة مستخدم §8.8** (توقيع/سياسة أمنية)؛
  قبوله بعدها: بناء Release بلا خصائص توقيع يفشل مغلقاً برسالة واضحة، وdebug بلا تغيير، وgrep
  كلمات مرور بالrepo =0. ‏F6 (مفاتيح RSA كاملة تحت `cfg(test)` فقط) يُغلق على التسجيل بلا دفعة
  كود وحدها: جرد المواضع الثلاثة موثّق ولا استخدام إنتاجي؛ أي توليد عابر مؤقت بديل يُقترح انحرافاً
  ويعود إليّ قبل التنفيذ. ‏F8 ‏(TruffleHog ‏`continue-on-error` في ‏ci.yml) على مرحلتين: تجهيز
  (نتائج الجولة محفوظة + مصادر الإيجابيات الكاذبة F6/F7 مسماة، بلا قلب الوضع) ثم **قلب الحظر
  (`continue-on-error: false`) مشروط ببطاقة مستخدم §8.8** (تغيير سياسة/بوابة أمنية)؛ قبوله بعدها:
  سرّ مزروع تجريبياً بفرع PR يُفشل الجولة، والشجرة النظيفة تمر، وأي سماحية مقيدة بمسار/قاعدة
  ضيقة موثقة لا بتعطيل عام. ‏F9 مغطى في Batch 1 ولا يُكرر هنا.

**قبول كل دفعة (عام):** تقرير محطة يسمّي كل وكيل بدوره ونموذجه ومهارته المحمّلة فعلياً
(مراجعة `ownWork` مستقلة معلنة النموذج حيث ذُكرت أعلاه)؛ خضرة CI حرفية بكل الوظائف عند SHA
الدفعة؛ اختبارات مسمّاة بالأسماء أعلاه؛ بصمتا sha256 كاملتان لأرتيفاكتات الدفعة؛ وصفر تغيير
سلوك خارج النطاق الموصّف. أي نقص = إعادة بقائمة عيوب مني قبل أي إغلاق. **لا دفعة تُطلق بهذا
القسم وحده**: الإطلاق الفعلي يبقى مشروطاً بـBatch 0 ثم G1 ثم بطاقتي F7/F8 عند مرحلتيهما،
والجبهة 4 (تجربة/مظهر) بعد ثبات الإقلاع كما في §25.

### إضافة دائمة (أمر مستخدم عبر المراقبة 2026-12-16) — الجبهتان 6 و7 بعد الطابور الحالي
تُضافان إلى جبهات البحث الدائمة (§8.11) **بعد الطابور الحالي §25/§26 وبواباته** (G1 ثم
‏Batch 1–3 وبطاقاتهما، والجبهة 4 بعد ثبات الإقلاع)، فلا تُقاطَع أي مهمة جارية ولا يُطلق
تنفيذ بذات هذه الإضافة؛ تُنفَّذ داخل المشروع بجلستيه (بحثٌ يمسح ويوصّف ← تنفيذٌ ينفّذ دفعات
ويعيد المقترحات ← بحثٌ يتحقق حرفياً ويغلق أو يعيد، كما في §25).

**(6) مسح آخر الميزات والتكنولوجيا (بحث مؤرّخ المصدر، دوري):** لكل مرشح (إصدار رئيسي/معيار/
قدرة منصة جديدة) مصدر أولي مؤرّخ (RFC/ملاحظات إصدار رسمية/وثائق منصات) وقرار معلّل واحد:
**تبنٍّ** بمواصفة موثقة هنا بمعايير قبول تُمرَّر لتنفيذك، أو **تأجيل** بسبب مسمّى حرفياً
(كسر/كلفة/تبعية غير ناضجة/تعارض بوابة) يُعاد فتحه بمسح لاحق. الدورية: عند إصدار رئيسي في
قائمة التتبع أدناه أو ربع سنوياً بحد أدنى، ما لم تسبقه حاجة موثقة أبكر تُسجَّل هنا أولاً.
قائمة التتبع ونُقط ارتكازها: منظومة Rust وأدواتها (‏hickory-dns بدرجته الحالية 0.26 وما بعدها
من كسر/قدرات، ‏tokio/rustls، وسلاسل الأدوات في CI)، أدوات Android (‏SDK/AGP/Kotlin/Compose/NDK
وحدود ‏targetSdk المتحركة)، معايير DNS الحديثة (تطورات ‏DoQ، ‏ECH وأثرها في سياسات نقاط
النهاية المشفرة، سياسات التشفير/الاكتشاف من جنس ‏DDR/SVCB المبحوثة في §11)، وأبحاث
الفلترة/أمن DNS (‏cloaking ردّي ورفض تضخيم ونماذج تهديد جديدة). رأس أولويات المسح الأول
(بعد بوابة إغلاق الانهيار G1): منظومة Rust/Android ثم معايير DNS/الفلترة والأمن أعلاه.
مهارة المسح المسمّاة في تقريره: ‏`research-summarize` (مصادر رسمية أولاً، فصل الحقائق عن
التوصيات، وتاريخ/نسخة كل مصدر). قبول إغلاق مسح: جدول مرشحين بمصدر مؤرّخ لكل واحد +
أثر الكسر على وحداتنا + قرار/سبب لكل مرشح + مواصفة كاملة لكل تبنٍّ قبل أي تمرير تنفيذي.

**(7) جبهة أمنية دائمة (مسح متكرر لا فحصاً واحداً):** نطاقها الدوري: ثغرات التبعيات والأسرار
في CI ‏(‏cargo-audit/deny ومسح الأسرار ومرحلتا F8 في §26)، مراجعة الصلاحيات/الأذونات وأسطح
الهجوم (ربط الإدارة ومصادقته، أذونات Android/VPN، حد ثقة MCP المحلي)، وتحديث نمذجة تهديد
المشروع بدلالتها الموثقة. إيقاعها: إعادة مسح عند كل دفعة مُغلقة (عند رأسها الجديد) وربع
سنوياً بحد أدنى، وأبكر بحدث موثق (ثغرة معلنة في تبعية قائمة، كشف سر، تغيير سطح هجوم). مخرجاتها
مواصفات إصلاح مرتبة بالخطورة تُمرَّر مباشرة للتنفيذ، وكل نتيجة بخطورة/موضع/دليل أو «لا نتيجة
في النطاق المفحوص» حرفياً مع قائمة «لم يُبلَغ بالأدلة». **الحرج يُرفع للمراقبة فوراً بسطر
حرفي** (استثناء معلوم من قاعدة سطر المحطة عند الإغلاق) وبالتوازي للقيادة التنفيذية.
مهارة المسح المسمّاة: ‏`security-audit` (+ مراجعة مستقلة `ownWork` معلنة النموذج لمسح
الدفعات الكبرى كما في §26). قبول إغلاق مسح: النطاقات الأربعة كلها بمحضر فحص أو نفي مقيد
بالمفحوص + مواصفات مرتبة أو إغلاق صريح «لا إصلاح» + سطر المحطة أدناه.

**التبليغ والحدود:** سطر محطة واحد لكل مسح مغلق أو تبنٍّ منفّذ القرار:
`محطة: مسح <6|7> مغلق — المرشح/النطاق + المصدر المؤرّخ + القرار/النتيجة + المهارة المستعملة`.
حدود §8.8 باقية بحذافيرها: تبنّي تقنية بكلفة أو تغيير بوابة/سياسة، وأي إطلاق/توقيع/حذف،
يتوقف ببطاقة مستخدم قبل التنفيذ؛ والمهارة المستعملة تُسمّى في كل تقرير مسح كما سُمّيت
مهارات الوكلاء في §25/§26 (لا أسماء ولا مهارات وهمية).

### مواصفة فكّ بوابة G1 قبل Batch 1 (أمر مستخدم عبر المراقبة 2026-12-16 — بحثية، التنفيذ للقيادة)
هذه المواصفة تسبق أي إطلاق لـBatch 1 الكودي في §26 (‏S24+F9 يبقى خلف G1 كما هو). لا كود من
جلسة البحث؛ القيادة تنفّذ والبحث يتحقق ويحكم. **لا رمز إقران ولا توكن ولا عنوان اقتران في
أي محادثة أو تقرير — كلها على الجهاز فقط.**

**معايير قبول G1 الحرفية (كلها شرط إغلاق، لا أغلبية):**
1. دليل التقاط مقبول (أدناه) في جلسة إطلاق واحدة على بصمة مثبّتة معلومة كاملة.
2. حكم H1/H2/H3 بحثي على النص الحرفي وحده بالعلامات المحددة مسبقاً في §22/§24، صادر قبل
   اعتماد أي إصلاح.
3. إصلاح تنفيذي واحد مبرَّر بالفئة المثبتة فقط (خريطة §22: توقيع←إصلاح واحد) بدفعة مجمّعة
   على فرع PR مع الحفاظ على Draft، بمهارة مسمّاة (`mobile-android`+`testing`) وتقرير يسمّي
   كل وكيل بدوره/نموذجه/مهارته المحمّلة فعلياً.
4. دليل إصلاح: خضرة CI كاملة بكل الوظائف عند SHA الإصلاح + اختبار انحدار مسمّى لمسار البدء
   (مكمّل لا بديل عن دليل الجهاز لأن CI ‏JVM لا ينفخ على ART) + بصمتا sha256 كاملتان
   (خارجية وداخلية) لأرتيفاكت البناء.
5. **ثبات إقلاع مثبت:** 3 إطلاقات باردة متتالية على جهاز المستخدم بالبصمة المصلحة نفسها،
   كلٌّ منها بلا أي FATAL في logcat، وصول للرئيسية بحالة محرك صادقة، وتدفق إذن VPN يكتمل
   أو يُرفض بسلام. أي ‏FATAL في أي إطلاق = G1 غير مستوفاة وتُعاد من الالتقاط.
6. حكم إغلاق G1 بحثي حرفي على الحزمة كاملة (التقاط+حكم فئة+كوميت/CI/بصمات+3 إطلاقات)؛
   قبله لا Batch 1 ولا Ready/دمج/نشر (الـpre-release الحالي وثيقة بناء لا جاهزية).

**قائمة إقران ADB للمستخدم خطوة بخطوة (على الجهاز فقط، بلا أسرار في المحادثات):**
1. فعّل خيارات المطوّر إن لزم (الإعدادات ← حول الهاتف ← اضغط «رقم البناء» 7 مرات)، ثم من
   خيارات المطوّر فعّل «تصحيح أخطاء USB اللاسلكي».
2. اختر «إقران الجهاز بإعدادات Wi-Fi» على الجهاز نفسه وتأكد أن الجهازين على الشبكة نفسها.
3. ستظهر على شاشة **جهازك وحده** نافذة فيها رمز إقران وعنوان اقتران: هذا الرمز يُدخَل في
   أداة الاقتران المحلية عند الطلب ولا يُرسَل أبداً في محادثة ولا يُصوَّر ولا يُبلَّغ؛ كذلك
   عنوان الاقتران المؤقت لا يُشارك. انقر «Allow» على حوار الإذن الظاهر على الجهاز فقط عند ظهوره.
4. عند نجاح الاقتران يظهر الجهاز «متصل» في قائمة أجهزة تصحيح الأخطاء اللاسلكية على الجهاز.
5. تتحقق القيادة بعدها بجسّ واحد متباعد عن حالة `adb_shell` فقط (جاهز/غير جاهز) بلا أي أسرار
   وبلا أوامر التقاط بعد؛ وعند الفشل: بدّل مفتاح تصحيح الأخطاء اللاسلكي وكرر على الشبكة نفسها
   مرة واحدة متباعدة مع إبلاغ توقيع الخطأ الحرفي فقط (بلا رمز/عنوان).
6. إن كان MCP مطفأً (حالة افتراضية بعد تصفير البيانات): فعّله من لوحة Phone Server **على
   الجهاز** وأصدر توكناً جديداً يُستعمل محلياً فقط ولا يُدوَّن في محادثة؛ ثم تؤكد القيادة
   البصمة المثبتة فعلياً من الجهاز (`pm path` + ‏sha256 للـbase.apk) قبل أي التقاط.

**معايير التقاط الانهيار المقبول (بوابة الحكم بالفئة):** بروتوكول الجلسة الواحدة:
‏force-stop ← مسح المخازن ← إطلاق بنقرة المستخدم ← تفريغ كامل فوري (‏crash+main) +
‏getprop ‏(release/sdk) + وضع ليلي/نهاري أو فشل جسّه حرفياً + ‏pidof ‏+ ‏exit-info إن توفر.
يُقبل الدليل فقط إذا حمل: نافذة إطلاق بـpid/حزمة ‏com.sanad.dns، تفريغي main+crash غير
صفريين فعلياً (لا عرض مفلتر/مدوّر)، بصمة مثبّتة كاملة، وكل أمر فاشل بغلطه الحرفي مميزاً عن
نتيجة فارغة. ناقص هذا = ‏NOT VERIFIED (لا حكم) ويُعاد التسليح؛ ولا تُحذف أسطر من المخرج
المسلّم (أي فلترة لاحقة مني موثقة). الحكم بالعلامات: سطر تهيئة التطبيق يقتل H6؛ سطر تحميل
`E/SanadCore` يثبت تجاوز لمسة المدير ويقتل H1/H4؛ ‏InflateException عند الإنشاء = H1؛
‏VerifyError/NoClassDefFound عند أول لمس `SanadManager` = H2؛ موت بإشارة/tombstone بلا
FATAL جاوية = H3. ويقع الحكم على شيفرة Android المطابقة لبصمة البناء المثبت عند رأسها.

**معايير قبول الإصلاح (حسب الفئة، بعد الحكم فقط):** مشترك: إصلاح الفئة المثبتة وحدها بلا
دفعات عشوائية (فئة متسلسلة تكشفها إعادة التقاط تُصلح تسلسلياً كلٌّ على حدة)، واختبار انحدار
مسار بدء مسمّى، وخضرة كاملة وبصمتان كاملتان وDraft باقٍ. ‏H1: وصول لعرض الواجهة بلا
InflateException وحالة صادقة معروضة. ‏H2: تجاوز أول لمس للمدير بلا فشل تحقق/صف، مع معالجة
سلسلة السبب (Caused-by) المثبتة نصاً لا تخميناً. ‏H3: بقاء العملية حية بعد تحميل/تهيئة
المكتبة الأصلية — نجاح أو تدهور جاوي رشيق لحالة «المحرك متوقف» بلا موت بإشارة. الإغلاق:
الحزمة الكاملة (التقاط الفئة+كوميت الإصلاح وبصماته+3 إطلاقات البند 5) تُحكم مني حرفياً؛
أي نقص = إعادة بقائمة عيوب، وG1 لا تُفتح بدونه ولا يُطلق Batch 1 (§26) قبله.

### أحكام بحثية على التقاط هذه الدورة وانحرافات تحضير Batch 1 ‏D1–D8 (2026-12-16)
**الالتقاط: مقبول كتقرير صادق، ‏NOT VERIFIED كدليل فئة.** الأخطاء الحرفية (غياب مشروعات
`phone`/`scratch`، رفض ‏logcat بلا علم dump، ‏Shizuku غير متصل/ممنوح وحالته stopped، ‏security
exceptions، رفض DUMP) مميزة عن الفراغات كما طلب §28، والتفريغ بمسار app-uid (‏crash=0،
‏main بلا markers، ‏pm path فارغ) لا يصلح أساس H1/H2/H3 ولا حكماً على وجود الحزمة. البصمة
المثبتة غير محددة بهذا المسار. إعادة التسليح كما بلّغت القيادة: خادم Shizuku + Allow (أو
اقتران ADB) ثم التقاط uid2000 كامل في جلسة إطلاق واحدة. لا إصلاح قبل الحكم.

**أحكام D1–D8 (ملزمة عند أي إطلاق بعد G1):**
- **D1 مقبول:** حارس F9 على الـlistener المفعّل فقط؛ المعطّل لا يربط أبداً وإعادة التحقق عند
  التفعيل/إعادة التحميل تحرسه. اختبارا القبول/الرفض واختبار المعطّل شرط بقاء.
- **D2 مقبول كنطاق v1 مصرّح جزئياً:** رفض مفاتيح مستوى-أول مجهولة في ‏dns/filtering/http
  لمستندات SANAD-الشكل + رفض ‏dns حاضر ناقص الحقول الحرجة. يبقى مفتوحاً مسمّى: المفاتيح
  المتداخلة، صرامة شكل AdGuard، وغياب قسم dns كلياً (افتراضيات قائمة) — لا يُغلق بند 2 كاملاً.
- **D3 مقبول مشروطاً بـD4:** المحوّل الأحادي القائم هو خريطة الهجرة (لا اختراع تحويلات لكل
  نسخة) مع بوابة 34 وتقرير migrate الميداني ‏imported/gate-only/dropped لكل مفتاح علوي.
- **D4 داخل النطاق وحاجب لإغلاق البند 3:** أسماء AdGuard الحقيقية snake_case لا تُستورد
  بهياكل camelCase الحالية. قبل أي إطلاق تُعدَّل الرقعة تحضيرياً: ‏alias ‏snake_case (مع بقاء
  camelCase توافقاً) للحقول التي ينوي المحوّل استيرادها + fixture ‏YAML ‏AdGuard أصلي snake_case
  باختبار استيراد/ترحيل مسمّى. الحقول غير الممثلة تصميماً تبقى ‏dropped-مُبلَّغاً لا name-mismatch،
  ويُعاد تسمية اختبار `blocked_services` المختبئ خلف الاسم إلى علّته الصحيحة. إن كبر النطاق
  عن الـaliases يُبلَّغ بجرد الحقول لي قبل الإطلاق وبند 3 يبقى مفتوحاً — لا إغلاق صامت.
- **D5 الربط النقلي مطلوب قبل إغلاق البند 4:** تُربط `handshake_timeout_secs` فعلياً ببناء
  عميل الـupstream المشفّر المستخدم (بدل/عبر الافتراضي الصلب 5s عند `engine.rs:147-162`)
  باختبار مسمّى عند منفذ البناء لا بتوقيت هش. إن تبين أن `tls_config: None` فجوة سابقة أوسع،
  تُسمّى مواقعها الدقيقة ويُفصل بنداً فرعياً مفتوحاً بتقرير الإطلاق — ولا يُغلق بند 4 على
  validator وحده. تعديل الرقعة في مرحلة التحضير قبل الإطلاق هو المسار المطلوب.
- **D6 التبعية معتمدة بشروط:** يُضاف محلل X.509 ‏Rust-خالص واحد يختاره التحضير عند التعديل
  (`x509-cert` أو `x509-parser`) بلا محلل/عملية خارجية، ويُحدَّث `Cargo.lock` عند الإطلاق عبر
  cargo ‏CI (لا محلياً)، ويشترط نجاح ‏cargo-deny (ترخيص/استشارات) في وظيفة Security Audit —
  عند فشلها يبقى بند 5 بنيوياً-فقط مفتوحاً مصرّحاً به. الفحص عند خطاف `validate_tls` القائم:
  تطابق زوج الشهادة/المفتاح ونافذة الصلاحية مقابل زمن النظام قبل الربط، باختبارات مسمّاة
  (زوج غير متطابق/منتهٍ/صالح) بـPEMs اختبارية فقط تُجرد مع F6.
- **D7 مقبول:** رمزا 0/2 لبند القبول هما ‏`sanadd --validate/--print-config` فقط؛ بقاء
  `sanad-migrate` على خروج 1 قائم موثّق بتقرير الإطلاق بلا توسيع نطاق.
- **D8 مقبول كمجهّزات اختبار فقط:** مسارات `/tmp` في `examples-batch1/` تبقى Fixtures موسومة
  كذلك لاجتياز فحص مجلد السجل في CI؛ أي مثال موجّه للمستخدمين يُكتب بـ`./logs` مع ملاحظة
  إنشاء المجلد بدل `/tmp`.

**عيوب تقرير التحضير المعادة للتصحيح قبل أي إطلاق (لا تُغلق محطة التحضير قبلها):**
‏(1) العدّادات مخالفة للفعل: هانكات الرقعة **22** لا 44، وأسماء الاختبارات الجديدة المعدودة
في REPORT ‏**41** اسماً لا 31، ومجموع دوال `test_` الفريدة في الملفات المعدّلة **49** لا 39 —
يُعاد الحساب ويُصحَّح REPORT وdiff-stat، وحصيلة CI عند الإطلاق هي الحاكمة. (2) قسم ADB في
REPORT يحمل أرقام إقران/عنوان مثال رقمية مخالفة لصيغة §28 — تُحذف الأرقام ويُستعاض
بـplaceholders ‏`<...>` فقط مع تأكيد «لا يُبلَّغ أبداً». (3) تعديلات D4/D5/D6 في الرقعة
التحضيرية نفسها (أو فجواتها المفتوحة مصرّحاً بها بمسميات البُنود أعلاه) مع diff-stat واختبارات
محدّثة. عدا ذلك نطاق التحضير (سكرتش فقط، رأس بعيد خام، صفر دفع/بناء محلي) واختباراته لم
تُنفَّذ بعد مصرّحاً بها — فلا ادعاء خضرة. **الحكم: التحضير معادٌ للتصحيح والتعديل، لا يُطلق
قبل G1 أصلاً، ولا يُعاد قبوله إلا بتقرير مصحّح.**

### خطة طوارئ Nemotron لمسارات المراجعة/التحقق المستقلة فقط (أمر مستخدم عبر المراقبة 2026-12-16)
**قرار الاعتماد (بحث):** تُعتمد السلسلة الآتية حصراً لمسارات المراجعة المستقلة (`ownWork`) والتحقق
الثقيل حيث عُيّن Nemotron — مراجعات إصلاح الانهيار والتشفير عند الحكم موضعها الأول — دون أي
تغيير في نماذج التنفيذ/البحث القائمة، وداخل بوابات المشروع كلها. النموذج الأساسي:
`nvidia-nim/nvidia/nemotron-3-ultra-550b-a55b` عبر حساب `nvidia-device` (كتالوج OpenChamber:
‏active، variants ‏low/medium/high). **لا يُعيَّن نموذج ولا يُنشأ طفل مراجعة قبل إثبات
completion حي بجسٍّ واحد متباعد** (مسار توليد nvidia-device أعاد تاريخياً 410 لغيره من النماذج).

**سلسلة الاحتياط عند نفاد/410/429/401:** جسُّ completion للمسار نفسه مرة واحدة متباعدة ←
‏`opencode/nemotron-3.5-super-vl-free` ← ‏`opencode/nemotron-3.5-lightning-free` ←
‏Muse Ember بحسابه الحي (الملاذ الموثق) ← ‏GLM-5.3 Flash إن كان الدور خفيفاً ← التوقف
بسطر المانع الحرفي للمراقبة. كل محاولة 401 تُعدُّ جسّاً محترماً (لا تكرار طرق)، ولا قتل لعمل
جارٍ ولا تجاوز لبوابة، ونماذج التنفيذ/البحث لا تتغير بهذه الخطة. كل تقرير محطة لمسار مراجعة
يسمّي: **نموذج المراجعة الحي + حالة completion + حساب المورد**، إضافة لتسمية الوكيل/المهارة
القائمة في §25/§26. تُطبَّق على إنشاءات القيادة للمراجعات المستقلة من الآن فصاعداً.

---
*هذه الخارطة وثيقة حية: كل إدماج جديد من بحث لاحق يُضاف هنا أولاً ثم يُبلَّغ للجلسة القائدة عبر GitHub وفق القاعدة الثابتة في §0.*
*اكتملت تقارير الوكلاء الثلاثة (§11 خوادم، §12 ‏Android/UX، §13 أداء/بروتوكولات) في 2026-12-15؛ §14–§30 بنود مراقبة/مستخدم لاحقة.*
