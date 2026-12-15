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

---
*هذه الخارطة وثيقة حية: كل إدماج جديد من بحث لاحق يُضاف هنا أولاً ثم يُبلَّغ للجلسة القائدة عبر GitHub وفق القاعدة الثابتة في §0.*
*اكتملت تقارير الوكلاء الثلاثة (§11 خوادم، §12 ‏Android/UX، §13 أداء/بروتوكولات) في 2026-12-15؛ §14–§16 تذاكر مراقبة محدودة لاحقة.*
