# B1 – Unauthenticated Automated Enumeration of Application Endpoints Leading to Reconnaissance Exposure (Revised — v7)

**Series:** B  
**Likelihood × Impact:** L 5 × I 3 = R 15 🟠 High  
**Evidence Confidence:** High  
**Affected Asset / System:** SWF Web Application (`/codi_swf`) + IIS + root-level endpoints + co-hosted services บน `gapp.codi.or.th`  
**Target / Environment:** Production  
**Analysis Date:** 2026-10-21  
**Log Range:** 2026-01-10 00:00:00 – 2026-01-16 23:59:59 (`u_ex260110.log` – `u_ex260116.log`)  
**Evidence Sources:** `result-detect_subsecond_bots.txt`, `result_rce.txt_report.txt`, `result_extract_webshell_risks.csv`, `result_insecureFileUpload.txt`, `analyze_rce.py`, `extract_webshell_risks.py`, `detect_subsecond_bots.py`, `InsecureFileUpload.py`, `u_ex260111.log`, `u_ex260115.log`, `Info.txt`

---

## Risk Statement

เนื่องจาก Web Application เปิดให้เข้าถึง endpoint ภายนอก business scope (WordPress paths, Drupal paths, `.env` variants, crypto wallet paths, PHP upload shells, `xmlrpc.php`, `/server-status`, `/config.json`, Joomla component paths) โดยไม่มีการตอบสนองด้วยการ block หรือ WAF challenge ที่เห็นได้ชัด และจากการตรวจสอบ log พบว่า automated scanner จากหลากหลาย IP ต่างประเทศทำการ enumerate endpoint ประเภท PHP shell และ upload directory ต่อเนื่อง 6 วัน (2026-01-10 – 2026-01-16) **โดยมี User-Agent ที่ระบุตัวเองชัดว่าเป็น bot (`ShellBot 2.0`) และ automation script (`Go-http-client/1.1`) รวมถึง UA ที่ spoof เป็น Chrome 108** — แม้การตอบกลับจะเป็น HTTP 404 (path ไม่มีอยู่จริง) แต่ไม่มีหลักฐานของ WAF block หรือ rate limiting ที่หยุดพฤติกรรมนี้ อาจทำให้ผู้โจมตีสามารถ enumerate และ map attack surface ของระบบได้อย่างต่อเนื่อง ส่งผลให้เกิดความเสี่ยงต่อการถูกโจมตีในขั้นถัดไป (exploitation, webshell upload, lateral movement)

---

## เหตุผลการให้คะแนน

- **Likelihood 5:** พบ sustained enumeration จากหลากหลาย IP ต่างประเทศ หลายวัน ต่อเนื่อง — **และ script v2 + `extract_webshell_risks.py` ยืนยันซ้ำ** ว่ามี PHP shell probing 11 ครั้งจาก 6 IP ต่อเนื่อง 6 วัน (2026-01-11 ถึง 2026-01-16) **โดยมี UA ที่ระบุตัวเองชัดว่าเป็น bot** — โดยไม่มี WAF block และ **E-08 ยืนยันเพิ่มว่า enumeration ครอบคลุมถึง Joomla template มากกว่า 80 path และ authentication path ของ WordPress**
- **Impact 3:** ยังไม่ยืนยัน successful exploitation (404 ทั้งหมด, sc-bytes=0) แต่เปิดเผย attack surface และแสดงถึงช่องว่าง defensive posture — **ยังไม่ escalate เป็น Impact 4** เพราะไม่มีหลักฐาน successful compromise
- **Risk Level:** High (15) — persistence 6 วัน + breadth ของ target set + multi-vector coverage + multi-IP distribution + **self-identified bot UA** + **auth-path probing**

---

## หมวดหมู่ความเสี่ยง

- **Primary Category:** Application Abuse / Automated Reconnaissance & Scraper Activity
  - internet-wide exploitation scans ครอบคลุมหลากหลาย vector รวมถึง PHP shell probing, upload directory enumeration, Joomla template enumeration และ WordPress auth-path probing
- **Secondary Categories:**
  - **Detection & Visibility (Logging+Configuration):** ตรวจพบได้แต่ไม่มี automated mitigation
  - **Network & Traffic Behavior Risk:** multi-vector, multi-IP, multi-day scanning pattern + self-identified bot UA
  - **Insecure Application Configuration:** root path ไม่ควรมี PHP shells (แม้ 404 ทั้งหมด)
  - **Trust Boundary & Access Control Failure:** co-hosted services บน `gapp.codi.or.th` ถูก scan ร่วมกัน

---

## หลักฐาน

### E-01 – WordPress & `.env` enumeration

**Source:** `result-detect_subsecond_bots.txt` — IP 157.245.58.0, 152.42.196.246, 91.224.92.99
**Timestamp:** 2026-01-11 03:24:42, 2026-01-11 15:25:45, 2026-01-14 12:30:04

**Observed Facts:**
- Targets: `/xmlrpc.php`, `/wp-includes/wlwmanifest.xml`, `/wp/wp-includes/wlwmanifest.xml`, `/blog/wp-includes/wlwmanifest.xml`, `/.env.dev`, `/public/.env`, `/.env`, `/api/.env`, `/src/.env`, `/staging/.env`, `/old/.env`, `/test/.env`
- Burst 5 reqs/sec ต่อเนื่องหลายชุด

**Security Interpretations:**
- เป็น automated scanner แบบ generalized
- การได้ HTTP 200 vs 404 ไม่ถูกบันทึกในรายงานนี้

### E-02 – Cryptocurrency wallet / server exposure enumeration

**Source:** `result-detect_subsecond_bots.txt` — IP 34.138.101.23, 35.216.254.237, 64.233.172.103
**Timestamp:** 2026-01-15 07:23:38, 2026-01-13 23:35:02

**Observed Facts:**
- Targets: `/wallet.dat`, `/keystore`, `/wallet.json`, `/server-status`, `/config.json`
- Burst 6 reqs ภายใน 1 วินาที

**Security Interpretations:**
- แสดงว่า scanner ครอบคลุมทั้ง crypto และ server-exposure vectors
- ไม่พบ response evidence

### E-03 – PHP upload shell probing

**Source:** `result-detect_subsecond_bots.txt` — IP 167.172.71.124, 143.110.207.95, 159.203.62.199, 45.133.7.141, 43.208.75.60, 43.210.15.136, 113.53.231.98
**Timestamp:** 2026-01-11 11:01:12, 2026-01-14 16:52:23, 2026-01-16 20:01:33

**Observed Facts:**
- Targets: `/1.php`, `/upl.php`, `/t4`, `/manage-file.php`, `/manage-ita.php`, `/upload-file.php`, `/booking/api/book.php`, `/booking/booking-api/book.php`, `/edocument-file.php`
- Bursts ≥5 reqs/sec

**Security Interpretations:**
- เป็น known webshell/backdoor enumeration list
- หาก webroot ไม่ได้ hardened จะเป็นช่องทาง RCE

### E-04 – WordPress plugin exploitation probes

**Source:** `result-detect_subsecond_bots.txt` — IP 220.247.224.162
**Timestamp:** 2026-01-13 11:13:16, 16:12:51

**Observed Facts:**
- Targets: `/wp-content/plugins/pwnd/pwnds.php`, `/wp-content/plugins/pwnd-1/pwnd.php`, `/wp-content/plugins/HelloDollyV2-1/hello_dolly_v2.php`, `/wp-content/plugins/WordPressCore-1/include.php`, `/wp-content/plugins/suffer/sec_upload.php`, `/modules/mod_simplefileuploadv1.3/elements/udd.php`

**Security Interpretations:**
- ตรงกับ CVE patterns ของ WordPress/Joomla
- ยังไม่ยืนยันว่ามีปลั๊กอินเหล่านั้นอยู่

### E-05 – Confirmed PHP shell probing via `analyze_rce.py`

**Source:** `result_rce.txt_report.txt`, `analyze_rce.py`
**Timestamp:** 2026-01-11 11:01:12 – 2026-01-16 20:01:35

**Observed Facts:**
- Script `analyze_rce.py` scan 7 ไฟล์ log, 688,960 lines — พบ **10 matches** ของ pattern `generic_php_shell`
- **Endpoint ที่ถูก probe:**
  - `/upl.php` (4 hits)
  - `/1.php` (4 hits)
  - `/wp-content/plugins/fix/up.php` (1 hit)
  - `/components/com_jbcatalog/libraries/jsupload/server/php/files/up.php` (1 hit)
- **IP ที่เกี่ยวข้อง:**
  - `167.172.71.124`: 2 hits
  - `143.110.207.95`: 2 hits
  - `159.223.96.80`: 2 hits
  - `159.203.62.199`: 2 hits
  - `220.247.224.162`: 1 hit
  - `45.133.7.141`: 1 hit
- **HTTP Status ของทั้ง 10 matches:** 404 (CLIENT_ERROR) — ไม่มี 200 หรือ 5xx
- **sc-bytes ของทั้ง 10 matches:** 0 (ไม่มี response body)
- **Timeline:** 2026-01-11 ถึง 2026-01-16 (6 วัน)
- **Pattern ที่ตรวจไม่พบ:** `xp_cmdshell`, `log4shell_jndi`, `reverse_bash`, `reverse_nc`, `php_system`, `php_eval`, `java_runtime_exec`, `webshell_path` (c99, r57, b374k, wso), `stager_wget`, `stager_curl`

**Security Interpretations:**
- **Positive finding:** PHP shell probing เป็นจริง — ไม่ใช่ false positive — และ IP ทั้ง 6 ตัวเป็น scanner ที่ probe ต่อเนื่อง 6 วัน
- **Cross-validate:** IP ทั้ง 6 ตัวปรากฏใน E-03 (sub-second bot report) แล้ว — script v2 ยืนยันซ้ำ
- **Coverage ขยาย:** script v2 พบเพิ่ม `/wp-content/plugins/fix/up.php` และ `/components/com_jbcatalog/.../up.php` ที่ E-03 ไม่ได้รายงาน — เป็น known CVE paths (WordPress "Fix" plugin, Joomla `com_jbcatalog`)
- **Negative finding:** ทั้ง 10 matches ได้ 404 และ sc-bytes=0 — **path ที่ probe ไม่มีอยู่จริง** — ยังไม่ยืนยัน successful exploitation

### E-06 – Confirmed PHP shell probing ต่อเนื่องหลายวัน (timeline)

**Source:** `result_rce.txt_report.txt` (Daily Timeline)
**Timestamp:** 2026-01-11 ถึง 2026-01-16

**Observed Facts:**
- **2026-01-11:** 2 events (IP 167.172.71.124: `/upl.php`, `/1.php`)
- **2026-01-13:** 3 events (IP 143.110.207.95: `/upl.php`, `/1.php`; IP 220.247.224.162: `/wp-content/plugins/fix/up.php`)
- **2026-01-14:** 1 event (IP 45.133.7.141: `/components/com_jbcatalog/.../up.php`)
- **2026-01-15:** 2 events (IP 159.223.96.80: `/upl.php`, `/1.php`)
- **2026-01-16:** 2 events (IP 159.203.62.199: `/upl.php`, `/1.php`)

**Security Interpretations:**
- **Sustained probing ต่อเนื่อง 6 วัน** — ไม่ใช่ isolated scan
- **Multi-IP distribution:** 6 IP ต่างประเทศ (DigitalOcean, Google Cloud, และอื่น ๆ)
- **Multi-endpoint coverage:** 4 endpoints (PHP shell + WordPress plugin + Joomla component)
- ไม่มี WAF block หรือ IP reputation block ที่มีผล — IP เดิมยัง probe ในวันถัดไป

### E-07 – Webshell Upload Directory & Self-Identified Bot UA (NEW)

**Source:** `result_extract_webshell_risks.csv`, `extract_webshell_risks.py`
**Timestamp:** 2026-01-11 11:01:12 – 2026-01-16 20:01:35

**Observed Facts:**

**11 records ของ PHP shell probing จาก 6 IP — ทั้งหมดได้ HTTP 404, sc-substatus 0, cs-uri-query `-`:**

| IP | Count | Endpoint | Matched Reason |
|---|---|---|---|
| `167.172.71.124` | 1 | `/1.php` | Access to Common Webshell Filename |
| `143.110.207.95` | 1 | `/1.php` | Access to Common Webshell Filename |
| `220.247.224.162` | 2 | `/wp-includes/images/include.php`, `/wp-includes/images/hello_dolly_v2.php` | Webshell Execution in Upload Directory |
| `45.133.7.141` | 3 | `/sites/default/files/index.php`, `/assets/images/adriv4.php`, `/components/com_jbcatalog/.../up.php` | Webshell Execution in Upload Directory |
| `159.223.96.80` | 1 | `/1.php` | Access to Common Webshell Filename |
| `159.203.62.199` | 1 | `/1.php` | Access to Common Webshell Filename |
| `220.247.224.162` | 2 (ซ้ำ 15 ม.ค.) | `/wp-includes/images/include.php`, `/wp-includes/images/hello_dolly_v2.php` | Webshell Execution in Upload Directory |

**User-Agent ที่พบ (สำคัญ):**

| User-Agent | จำนวน Records | IP | การตีความ |
|---|---|---|---|
| **`ShellBot 2.0`** | 4 records | `220.247.224.162` (13, 15 ม.ค.) | **UA ที่ระบุตัวเองชัดว่าเป็น bot** — ไม่พยายามซ่อนตัว |
| **`Go-http-client/1.1`** | 3 records | `45.133.7.141` (14 ม.ค.) | **UA ของ Go script** — automated scanner ชัดเจน |
| **`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ... Chrome/108.0.0.0 Safari/537.36`** | 4 records | `167.172.71.124`, `143.110.207.95`, `159.223.96.80`, `159.203.62.199` | **UA ที่ spoof เป็น Chrome 108** — UA ปลอม |

**Endpoint ที่เป็น Upload Directory หรือ Known Webshell Path:**

- `/wp-includes/images/include.php` — WordPress upload directory ที่ควรเป็น static เท่านั้น (ไม่ควรมี PHP execute)
- `/wp-includes/images/hello_dolly_v2.php` — ไฟล์ PHP ใน upload directory
- `/sites/default/files/index.php` — Drupal upload directory
- `/assets/images/adriv4.php` — **known webshell name** (`adriv4` เป็นชื่อ webshell ที่แพร่หลาย)
- `/components/com_jbcatalog/libraries/jsupload/server/php/files/up.php` — Joomla component upload path

**Security Interpretations:**

- **Positive finding:** script `extract_webshell_risks.py` ยืนยันซ้ำว่า PHP shell probing เป็นจริง — และ **เพิ่มมิติใหม่ 3 ประการ:**
  1. **Self-Identified Bot UA:** `ShellBot 2.0` — UA ที่ประกาศตัวเองชัดเจนว่าเป็น bot ไม่พยายามซ่อนตัว — สอดคล้องกับ known botnet/malware family
  2. **Automation Script UA:** `Go-http-client/1.1` — UA ของ Go script — automated scanner ที่ไม่ใช่ browser
  3. **Spoofed Browser UA:** Chrome 108 — UA ที่ปลอมเป็น browser ปกติ — เป็น evasion technique
- **Upload Directory Probing:** endpoint ที่ probe อยู่ใน upload directory ของ CMS หลายตัว (WordPress, Drupal, Joomla) — ซึ่งเป็น **known webshell vector** — ถ้า webroot ไม่ hardened จะเป็นช่องทาง RCE
- **Known Webshell Name:** `/assets/images/adriv4.php` — `adriv4` เป็นชื่อ webshell ที่แพร่หลายใน underground forum
- **Negative finding:** ทั้ง 11 records ได้ 404, sc-substatus 0 — **path ที่ probe ไม่มีอยู่จริง** — ยังไม่ยืนยัน successful exploitation
- **Coverage ขยาย:** script นี้พบ endpoint ที่ `analyze_rce.py` ไม่ได้รายงาน — `/wp-includes/images/include.php`, `/wp-includes/images/hello_dolly_v2.php`, `/sites/default/files/index.php`, `/assets/images/adriv4.php`
- **`cs-uri-query` = `-` ทั้งหมด** — ยืนยันซ้ำว่า query string ไม่ถูก log — สอดคล้องกับ F3 E-06
- **ข้อจำกัด:** script ให้ Risk_Score 25 (5×5 Critical) โดยไม่ discriminate ระหว่าง 404 vs 200 — เป็น **over-scoring** — ควรตีความเป็น **High (404 ทั้งหมด)** ไม่ใช่ Critical

### E-08 – Joomla Template Enumeration และการ Probe Authentication Path ของ WordPress (NEW)

**Source:** `result_insecureFileUpload.txt:74524-74599`, `u_ex260111.log:265-277`, `u_ex260115.log:136152-136165`
**Timestamp:** 2026-01-11 23:16:59 – 2026-01-15 21:10:40

**Observed Facts:**

**ส่วนที่ 1 — Joomla template enumeration จาก IP `45.133.7.141` (UA `Go-http-client/1.1`):**

- 2026-01-14 10:02:53 – 10:03:39 (46 วินาที) ยิง path รูปแบบ `/templates/<theme>/index.php` และ `/templates/<theme>/error.php` มากกว่า 80 path ต่อเนื่อง
- theme ที่ถูกไล่ ได้แก่ `protostar`, `beez3`, `beez5`, `beez_20`, `beez`, `isis`, `hathor`, `atomic`, `cassiopeia`, `atum`, `rhuk_milkyway`, `rhuk_solarflare_ii`, `ja_purity`, `ja-helio-farsi`, `JMart`, `Genius`, `Hoxa`, `Jollyany`, `Aaika`, `RiverS`, `Globy`, `Yatra`, `Binv`, `Eatoreh`, `BeginDot`, `madeyourweb`, `Jollyany` รวมถึงชุด `/administrator/templates/*/`
- ทุกคำขอเป็น method GET และได้ **HTTP 404** ทั้งหมด
- ในชุดเดียวกันยังมี `/modules/mod_simplefileuploadv1.3/elements/udd.php`, `/components/com_jbcatalog/libraries/jsupload/server/php/files/up.php`, `/assets/images/adriv4.php`

**ส่วนที่ 2 — Authentication-path probing บน WordPress:**

- **2026-01-11 23:16:59 – 23:17:27 (28 วินาที):** GET 13 ครั้ง จาก **13 IP ต่างกัน** (`45.187.6.241`, `201.220.130.47`, `140.213.200.26`, `196.188.104.208`, `102.219.228.2`, `181.115.171.4`, `105.163.2.182`, `41.142.105.247`, `180.244.33.122`, `186.82.84.22`, `189.216.232.30`, `190.6.50.107`, `125.235.236.197`) ยิง `/wp-login.php`, `/codi_swf/wp-login.php`, `/codi_swf/login/wp-login.php` — UA เดียวกัน `Chrome/131.0.0.0` ทั้งหมด, 404 ทั้งหมด
- **2026-01-15 20:37:36:** POST 3 ครั้งในวินาทีเดียวกัน จาก IP `208.84.101.216` (UA `Chrome/90`) ยิง `/wp-login.php`, `/wp-admin`, `/login` พร้อม `Referer: https://gapp.codi.or.th/wp-admin/` — 404 ทั้งหมด
- **2026-01-15 21:10:38 – 21:10:40:** GET 2 ครั้ง จาก IP `86.54.25.171` (UA `Chrome/119`) ยิง `/wp-login.php` พร้อม `Referer: https://www.google.com` — 404 ทั้งหมด
- รวมทั้งชุด **18 คำขอ จาก 15 IP** ภายในช่วง log

**Security Interpretations:**

- **Positive finding:** การ enumerate ครอบคลุมทั้ง Joomla template enumeration (มากกว่า 80 path) และการ probe authentication path ของ WordPress — เป็นชุด path ที่กว้างกว่าที่รายงานไว้ใน E-03/E-04 อย่างมีนัยสำคัญ
- **IP rotation:** 13 IP ที่ยิงใน 28 วินาทีด้วย UA เดียวกันและจังหวะห่างกัน 2–4 วินาที สอดคล้องกับเครื่องมือสแกนตัวเดียวที่หมุน exit IP มิใช่ผู้โจมตี 13 ราย — สอดคล้องกับข้อจำกัดที่ระบุในข้อ 8 ของการวิเคราะห์
- **Authentication path:** การ probe `/wp-login.php`, `/wp-admin` และ `/login` เป็นการหาจุดยืนยันตัวตนเพื่อทำ credential attack ในขั้นถัดไป — แม้ยังไม่พบการส่ง credential ใด ๆ ในหลักฐาน
- **Negative finding:** 404 ทั้งหมด — path ไม่มีอยู่จริงบน SWF ซึ่งเป็น ASP.NET; ไม่มีหลักฐานว่ามี WordPress ติดตั้งอยู่จริง หรือมีการยืนยันตัวตนสำเร็จ
- **ข้อจำกัด:** ไม่มี POST body และ `cs-username` เป็น `-` — ไม่สามารถยืนยันได้ว่ามีการส่ง username/password ในการยิง `/wp-login.php` หรือไม่; การที่ 13 IP ใช้ UA เดียวกันสนับสนุนสมมติฐานเครื่องมือเดียว แต่ยังไม่ยืนยันว่า coordinated

### E-09 – แหล่งที่มาของ traffic: hosting ASN และ residential botnet (NEW)

**Source:** `result_ip_intel.csv`, `ip_intel.py` (ตรวจเมื่อ 2026-10-23 ผ่าน ip-api.com และ DNSBL)
**Timestamp:** 2026-01-10 – 2026-01-16 (ช่วง log) / 2026-10-23 (ข้อมูล ASN ปัจจุบัน)

**Observed Facts:**
- กลุ่ม Malicious 18 รายมาจาก **hosting/VPS เป็นหลัก**: DigitalOcean (AS14061) 8 ราย · Google Cloud (AS396982, AS15169) 2 ราย · Amazon (AS16509) 2 ราย · UAB Host Baltic · GSL Networks · Sri Lanka Telecom · Advin Services · Shereverov Marat
- กลุ่ม auth-burst 13 รายกระจายใน **11 ประเทศ** (Venezuela 2, Indonesia 2, Bolivia, Colombia, Ethiopia, Honduras, Kenya, Mexico, Morocco, South Africa, Vietnam) — ทั้งหมดเป็น ISP ครัวเรือน/มือถือ ไม่ใช่ hosting
- DNSBL: มีเพียง **9 ราย** ที่ติดรายการที่มีความหมาย — **SBL 1** (`86.54.25.171`) · **XBL 6** · **CSS 2**; อีก 40 รายติดเพียง **PBL** ซึ่งเป็นเพียงช่วง IP ของผู้ให้บริการ

**Security Interpretations:**
- การกระจุกใน hosting ASN ทำให้การบล็อกทีละ IP ไร้ประสิทธิภาพ เพราะผู้โจมตีสร้างเครื่องใหม่ได้ในราคาต่ำ — ควรใช้ ASN-level หรือ behavioral rule
- การกระจาย 11 ประเทศบน ISP บ้าน ยืนยันลักษณะ **residential botnet/proxy** (เครื่องที่ถูกยึด) ไม่ใช่ผู้โจมตีอิสระ 13 ราย
- **PBL ไม่ใช่สัญญาณอันตราย** — ถ้านำไปใช้เป็นเกณฑ์บล็อกจะตัดผู้ใช้บริการอินเทอร์เน็ตบ้านของไทยจำนวนมาก
- ข้อจำกัด: ASN เป็นข้อมูล ณ 2026-10-23 ไม่ใช่วันเกิดเหตุ และไม่ทราบว่าผู้ให้บริการ hosting รายใดถูกใช้เป็น C2 หรือเพียงใช้สแกน

---

## การวิเคราะห์ช่องโหว่และความเสี่ยง

1. **Open Attack Surface Enumeration:**
   - **Evidence:** E-01, E-02, E-03, E-04, E-05, E-06, E-07
   - **Analysis:** automated scanner ทำงานต่อเนื่องโดยไม่ถูก block — multi-vector (WordPress, Drupal, Joomla, .env, crypto wallet, PHP shell, plugin CVE)
   - **Potential Impact:** แผนที่ attack surface ถูกเปิดเผยแก่ผู้โจมตี
   - **Limitation:** 404 ทั้งหมด — ไม่ยืนยัน successful exploitation

2. **PHP Shell Probing Confirmed (Positive Finding):**
   - **Evidence:** E-05, E-06, E-07
   - **Analysis:** script v2 + extract_webshell_risks ยืนยันว่า 6 IP probe PHP shell paths ต่อเนื่อง 6 วัน — เป็น known scanner target (`/1.php`, `/upl.php`) และ known CVE paths (`/wp-content/plugins/fix/up.php`, `/components/com_jbcatalog/.../up.php`) และ upload directory paths (`/wp-includes/images/`, `/sites/default/files/`, `/assets/images/`)
   - **Potential Impact:** หาก webroot ไม่ hardened จะเป็นช่องทาง RCE
   - **Limitation:** ทั้ง 11+10 matches ได้ 404, sc-bytes=0 — path ไม่มีอยู่จริง — แต่ไม่ได้หมายความว่าไม่มี shell ที่ path อื่น

3. **Self-Identified Bot UA (`ShellBot 2.0`):**
   - **Evidence:** E-07
   - **Analysis:** UA `ShellBot 2.0` ปรากฏ 4 records จาก IP `220.247.224.162` ต่อเนื่อง 2 วัน (13, 15 ม.ค.) — เป็น UA ที่ระบุตัวเองชัดว่าเป็น bot — ไม่พยายามซ่อนตัว — สอดคล้องกับ known botnet/malware family
   - **Potential Impact:** บ่งชี้ว่า attacker ใช้ tooling ที่เฉพาะเจาะจง — ไม่ใช่ generalized scanner — อาจเป็น targeted campaign
   - **Limitation:** ไม่ยืนยันว่าเป็น botnet เดียวกันหรือ coordinated กับ IP อื่น

4. **Automation Script UA (`Go-http-client/1.1`):**
   - **Evidence:** E-07
   - **Analysis:** UA `Go-http-client/1.1` ปรากฏ 3 records จาก IP `45.133.7.141` — เป็น UA ของ Go script — automated scanner ชัดเจน — ไม่พยายามซ่อนตัว
   - **Potential Impact:** บ่งชี้ว่า attacker ใช้ custom tooling — อาจเป็น targeted exploitation
   - **Limitation:** Go-http-client เป็น UA ทั่วไปของ Go library — ไม่ยืนยันว่าเป็น malicious tool เฉพาะ

5. **Spoofed Browser UA (Chrome 108):**
   - **Evidence:** E-07
   - **Analysis:** UA Chrome 108 ปรากฏ 4 records จาก 4 IP — เป็น UA ที่ปลอมเป็น browser ปกติ — เป็น evasion technique — อาจหลุด WAF rule ที่ block UA ที่ระบุตัวเองเป็น bot
   - **Potential Impact:** การ spoof UA ทำให้ WAF rule ที่ block UA แบบ `ShellBot 2.0` ไม่ทำงานกับ IP เหล่านี้
   - **Limitation:** Chrome 108 เป็น UA ที่แพร่หลาย — ไม่ยืนยัน spoofing vs legitimate browser

6. **Upload Directory Probing:**
   - **Evidence:** E-07
   - **Analysis:** endpoint `/wp-includes/images/include.php`, `/wp-includes/images/hello_dolly_v2.php`, `/sites/default/files/index.php`, `/assets/images/adriv4.php` — อยู่ใน upload directory ของ CMS หลายตัว — ควรเป็น static เท่านั้น — ถ้า PHP execute ใน upload directory ได้ จะเป็น webshell vector
   - **Potential Impact:** ถ้า webroot misconfigured (PHP execute ใน upload dir) จะเป็นช่องทาง RCE
   - **Limitation:** ทั้งหมด 404 — ไม่ยืนยันว่า PHP execute ได้หรือไม่

7. **Webroot Hygiene (404 Responses):**
   - **Evidence:** E-05, E-07
   - **Analysis:** การที่ path ที่ probe ได้ 404 แสดงว่า webroot ไม่มีไฟล์ PHP shell ที่ path เหล่านั้น — เป็น positive sign
   - **Potential Impact:** ลดความเสี่ยง RCE จาก path ที่ probe
   - **Limitation:** ไม่ได้ตรวจ path อื่น — attacker ที่ upload shell สำเร็จจะอยู่ที่ path ที่ไม่ใช่ `/upl.php`

8. **Multi-IP Distribution:**
   - **Evidence:** E-05, E-06, E-07
   - **Analysis:** 6 IP ต่างประเทศ — DigitalOcean (167.172.71.124, 159.203.62.199, 159.223.96.80), Google Cloud (35.216.254.237), และอื่น ๆ
   - **Potential Impact:** single-IP block จะไม่หยุด — ต้อง ASN/behavioral block
   - **Limitation:** ไม่ยืนยัน coordinated vs independent opportunistic scanning

9. **Joomla Template Enumeration และ Authentication-Path Probing:**
   - **Evidence:** E-08
   - **Analysis:** มีการไล่ template ของ Joomla มากกว่า 80 path ภายใน 46 วินาที และมีการ probe authentication path ของ WordPress (`/wp-login.php`, `/wp-admin`, `/login`) รวม 18 คำขอ จาก 15 IP — โดย 13 รายยิงภายใน 28 วินาทีด้วย UA เดียวกัน
   - **Potential Impact:** บ่งชี้ว่า scanner มีรายการ path ของ CMS หลายตัวครบถ้วน และกำลังหาจุดยืนยันตัวตนเพื่อทำ credential attack — หากมี WordPress/Joomla ติดตั้งบน `gapp.codi.or.th` จะเป็นเป้าถัดไปทันที
   - **Limitation:** ทั้งหมด 404 และไม่มี POST body/`cs-username` — ไม่ยืนยันการส่ง credential หรือการยืนยันตัวตนสำเร็จ

---

## Control ที่ล้มเหลวหรือไม่เพียงพอ

| Control | สถานะ | หลักฐาน | ช่องว่าง | Related Component |
|---|---|---|---|---|
| WAF Automated Scanning Block | Not Observed | E-01–E-08 | ไม่พบ challenge/block ใน log | WAF |
| WAF RCE Rule (ModSecurity CRS 932xxx) | Not Observed | E-05, E-07 | ไม่มี evidence | WAF |
| WAF UA-Based Block (`ShellBot 2.0`) | Not Observed | E-07 | UA `ShellBot 2.0` ยัง probe — ไม่ถูก block | WAF |
| WAF UA-Based Block (`Go-http-client`) | Not Observed | E-07 | UA `Go-http-client` ยัง probe — ไม่ถูก block | WAF |
| WAF UA Spoofing Detection | Not Observed | E-07 | UA Chrome 108 จาก 4 IP — ไม่ถูก block | WAF |
| IP Reputation Blocking | Not Observed | E-06 | IP probe ซ้ำ 6 วันไม่ถูก block | Firewall / WAF |
| Rate Limiting | Partial | E-01 | มีการจำกัดบางส่วนแต่ไม่หยุด | WAF |
| Geo-Blocking / ASN Blocking | Not Observed | E-05 | IP ต่างประเทศยังเข้าถึง | Firewall |
| Server Banner Obfuscation | Unknown | E-02 | ไม่มีข้อมูล response | IIS |
| Webroot File Allowlist | Unknown | E-05, E-07 | ไม่มีหลักฐาน (แต่ 404 เป็น positive sign) | IIS |
| **PHP Execution Prevention in Upload Directory** | **Unknown** | **E-07** | **ไม่มีข้อมูล config (แต่ 404 เป็น positive sign)** | **IIS** |
| Error Page Information Disclosure | Unknown | - | - | IIS |
| Outbound Blocking of Scanning IPs | Not Observed | E-06 | IP เหล่านี้ยังสแกนซ้ำ | Firewall |
| **WAF Block ของ WordPress/Joomla Login & Admin Path** | **Not Observed** | **E-08** | **probe `/wp-login.php`, `/wp-admin`, `/templates/*` 18 คำขอ จาก 15 IP — ไม่ถูก block; 13 IP ยิงได้ภายใน 28 วินาที** | **WAF** |
| File Integrity Monitoring | Unknown | E-05, E-07 | ไม่มีข้อมูล | Host-based |
| **Logging Coverage (cs-uri-query, cs(Cookie))** | **Unknown** | **E-05, E-07** | **cs-uri-query = `-` ทั้งหมด — ไม่ยืนยันว่าเปิดหรือปิด** | **IIS** |

> `Not Observed` หมายถึงไม่พบการทำงานของ Control จากหลักฐาน
> `Unknown` หมายถึงข้อมูลไม่เพียงพอ ไม่ใช่การยืนยันว่า Control ไม่มีอยู่

---

## Gap Analysis

- **Category:** Newly Identified Risk (updated with new evidence)
- **Previous Baseline:** -
- **Current Observation:**
  - พบ generalized scanner ครอบคลุม WordPress, Drupal, Joomla, .env, crypto wallet, PHP shell, plugin CVE ต่อเนื่อง 6 วัน
  - **script v2 + extract_webshell_risks ยืนยันซ้ำ** ว่า PHP shell probing เป็นจริงจาก 6 IP (11 records + 10 matches)
  - **เพิ่มมิติใหม่:** UA `ShellBot 2.0` (self-identified bot), `Go-http-client/1.1` (automation script), Chrome 108 (spoofed) — และ upload directory probing
  - **E-08 (NEW):** Joomla template enumeration มากกว่า 80 path ภายใน 46 วินาที (IP `45.133.7.141`) และ authentication-path probing ของ WordPress 18 คำขอ จาก 15 IP — ยืนยัน breadth ของ enumeration และการหา authentication endpoint
  - ทั้ง 11 records ได้ 404, sc-substatus 0 — path ไม่มีอยู่จริง — เป็น positive sign ของ webroot hygiene
  - แต่ scanner ยัง probe ต่อเนื่อง — ไม่มี WAF block หรือ IP reputation block ที่มีผล — **และไม่มีการ block UA ที่ระบุตัวเองเป็น bot**
- **Change:** Strengthened evidence — positive finding ยืนยัน PHP shell probing + self-identified bot UA + upload directory probing + Joomla template enumeration + auth-path probing — แต่ไม่มี successful exploitation
- **Rationale:** ไม่มี baseline รายงานความเสี่ยงระบบ SWF ก่อนหน้า — evidence ใหม่ strengthen B1 แต่ไม่เปลี่ยน Likelihood หรือ Impact

---

## Cyber Kill Chain Analysis

| Phase | Applicability | Evidence | Analysis |
|---|---|---|---|
| Reconnaissance | Observed | E-01–E-08 | automated enumeration ชัดเจน — PHP shell probing + upload directory + Joomla template sweep + auth-path probing + self-identified bot UA |
| Weaponization | Indicated | E-07 | UA `ShellBot 2.0` และ `Go-http-client` สอดคล้อง weaponized tooling |
| Delivery | Indicated | E-01, E-05, E-07 | HTTP GET ถูกส่งตรง — path-based probing |
| Exploitation | Not Determined | E-05, E-07 | 404 ทั้งหมด, sc-bytes=0 — ไม่มี successful exploitation |
| Installation | Not Determined | E-03, E-05, E-07 | ไม่มี successful upload evidence |
| Command & Control | Not Determined | E-07 | UA `ShellBot 2.0` สอดคล้อง C2 แต่ไม่ยืนยัน |
| Actions on Objectives | Not Determined | - | ไม่มี data retrieval evidence |

**Progression Assessment:** Reconnaissance ปรากฏชัด (Observed) — Weaponization และ Delivery มี Indication — แต่ Exploitation, Installation, C2, Actions on Objectives ยัง Not Determined

**ข้อจำกัด:** ไม่มี HTTP status breakdown ใน E-01–E-04; E-05, E-07, E-08 มี 404 ทั้งหมดแต่ไม่ครอบคลุม POST body; ไม่มี WAF action log; `cs-uri-query` = `-` ทั้งหมด

---

## ข้อแนะนำ

> **ข้อควรระวังจากการตรวจ gateway (2026-10-23):** ผู้ใช้ภายในองค์กรทั้งหมดออกอินเทอร์เน็ตผ่าน **`61.19.97.226`** — การบล็อกหรือ rate limit ตาม IP จะกระทบพนักงานทุกคนพร้อมกัน จึงต้องยกเว้น IP นี้ในทุก rule และบันทึกไว้ใน Block Decision Record (ดู F5 E-08, F4 ตารางที่ 4)

### Immediate / Short-term (Quick Win)

1. **Block IP ทั้ง 6 ตัว ณ Firewall / WAF**
   - `167.172.71.124`, `143.110.207.95`, `159.223.96.80`, `159.203.62.199`, `220.247.224.162`, `45.133.7.141`
   - **Priority:** Critical
   - **Owner:** Network / Firewall Team
   - **Estimated Effort:** Low
   - **Verification:** retest จาก IP เหล่านั้น ต้องได้ deny ที่ firewall

2. **Block UA `ShellBot 2.0` และ `Go-http-client` ณ WAF** *(NEW)*
   - **Priority:** Critical
   - **Owner:** WAF Team
   - **Estimated Effort:** Low
   - **Verification:** simulate request ด้วย UA เหล่านี้ ต้องได้ 403

3. **เปิด WAF Rule Set สำหรับ WordPress / Drupal / Joomla / .env / PHP shell / plugin CVE patterns**
   - โดยเฉพาะ ModSecurity CRS 932xxx (RCE) และ 933xxx (PHP)
   - **Priority:** Critical
   - **Owner:** WAF Team
   - **Estimated Effort:** Low
   - **Verification:** simulate `/upl.php`, `/1.php`, `/wp-includes/images/include.php`, `/sites/default/files/index.php`, `/assets/images/adriv4.php` ต้องได้ 403

4. **Block path authentication ของ CMS ที่ไม่มีอยู่จริง (`/wp-login.php`, `/wp-admin`, `/login`) ณ WAF** *(NEW — E-08)*
   - **Priority:** High
   - **Owner:** WAF Team
   - **Estimated Effort:** Low
   - **Verification:** simulate POST `/wp-login.php` และ `/wp-admin` ต้องได้ 403 ก่อนถึง origin

5. **เปิด Geo-Blocking สำหรับ path ที่ไม่ใช่ของ SWF**
   - **Priority:** High
   - **Owner:** Network / WAF
   - **Estimated Effort:** Medium
   - **Verification:** scan จาก IP ต่างประเทศต้องถูก deny

6. **ตรวจสอบ Webroot ของ `gapp.codi.or.th` ว่ามีไฟล์ PHP shell ค้างอยู่หรือไม่**
   - โดยเฉพาะ `/wp-includes/images/`, `/sites/default/files/`, `/assets/images/`, `/wp-content/uploads/`, `/uploads/`, `/tmp/`
   - **Priority:** Critical
   - **Owner:** IIS Admin / System Owner
   - **Estimated Effort:** Low
   - **Verification:** enumerate path ต้องได้ 404 (ไม่ใช่ 200)

7. **ตรวจสอบ IIS config ว่า PHP execute ใน upload directory ได้หรือไม่** *(NEW)*
   - **Priority:** Critical
   - **Owner:** IIS Admin
   - **Estimated Effort:** Low
   - **Verification:** ทดสอบ upload ไฟล์ `.php` ไปที่ upload dir — ต้องไม่ execute

8. **เปิด IIS `cs-uri-query` และ `cs(Cookie)` logging**
   - **Priority:** High
   - **Owner:** IIS Admin
   - **Estimated Effort:** Low
   - **Verification:** sample log แสดง query string และ cookie ครบทุก request

9. **ปิด Directory Listing และลบ Default IIS/Apache files**
   - **Priority:** High
   - **Owner:** IIS Admin
   - **Estimated Effort:** Low
   - **Verification:** `curl` path ที่ถูก probe ต้องได้ 404

### Long-term / Architectural Fix

1. **Implement Trust Boundary Isolation ระหว่าง SWF และ co-hosted services**
   - **Priority:** High
   - **Owner:** Network / Security Architecture
   - **Estimated Effort:** High
   - **Verification:** network diagram + firewall rule review + segmentation test

2. **ย้าย SWF ไปยัง vhost หรือ subdomain เฉพาะ (`swf.codi.or.th`) พร้อม webroot ที่แยกจากบริการอื่น**
   - **Priority:** High
   - **Owner:** Infrastructure / System Owner
   - **Estimated Effort:** Medium
   - **Verification:** scan SWF vhost ต้องไม่พบ path ที่ไม่ใช่ของ SWF

3. **Implement Egress Filtering (Outbound Firewall) เพื่อป้องกัน lateral movement**
   - **Priority:** High
   - **Owner:** Network
   - **Estimated Effort:** High
   - **Verification:** simulation lateral movement ต้องถูก block

4. **Implement Reverse Proxy Path Filtering (allowlist per vhost)**
   - **Priority:** Medium
   - **Owner:** Infrastructure
   - **Estimated Effort:** Medium
   - **Verification:** path ผิด allowlist ต้องได้ 404/403 ก่อนถึง origin

5. **Implement Automated Response (fail2ban / IIS Dynamic IP Restrictions) สำหรับ repeated scanner IP**
   - **Priority:** High
   - **Owner:** IIS Admin / SOC
   - **Estimated Effort:** Medium
   - **Verification:** scan ซ้ำ > threshold ต้องถูก auto-block

6. **Implement UA-Based Detection และ Blocking (ShellBot, Go-http-client, และ UA ที่ระบุตัวเองเป็น bot อื่น ๆ)** *(NEW)*
   - **Priority:** High
   - **Owner:** WAF Team / SOC
   - **Estimated Effort:** Medium
   - **Verification:** UA ที่ระบุตัวเองเป็น bot ต้องถูก block ที่ WAF

---

## References

- **MITRE ATT&CK T1595:** Active Scanning
- **MITRE ATT&CK T1592:** Gather Victim Host Information
- **MITRE ATT&CK T1190:** Exploit Public-Facing Application
- **MITRE ATT&CK T1133:** External Remote Services
- **MITRE ATT&CK T1036:** Masquerading (relevance: UA spoofing)
- **MITRE ATT&CK T1110:** Brute Force (relevance: auth-path probing ใน E-08)
- **CWE-200:** Exposure of Sensitive Information to an Unauthorized Actor
- **CWE-284:** Improper Access Control
- **CWE-668:** Exposure of Resource to Wrong Sphere
- **CWE-441:** Unintended Proxy or Intermediary ('Confused Deputy')
- **CWE-434:** Unrestricted Upload of File with Dangerous Type
- **CWE-430:** Deployment of Wrong Handler
- **CWE-89:** SQL Injection (relevance: plugin CVE paths)
- **CWE-307:** Improper Restriction of Excessive Authentication Attempts (relevance: auth-path probing)
- **OWASP ASVS V1:** Architecture, Design and Threat Modeling (trust boundary)
- **OWASP ASVS V13:** API and Web Service
- **ISO/IEC 27002:2022 Control 8.20:** Networks security
- **ISO/IEC 27002:2022 Control 8.21:** Security of network services
- **ISO/IEC 27002:2022 Control 8.22:** Segregation of networks
- **ISO/IEC 27002:2022 Control 8.23:** Web filtering
- **ISO/IEC 27002:2022 Control 8.26:** Application security requirements
- **พ.ร.บ.คอมพิวเตอร์ มาตรา 5, 7:** การเข้าถึงระบบโดยไม่ได้รับอนุญาต และการกระทำต่อข้อมูล
- **พ.ร.บ.การรักษาความมั่นคงปลอดภัยไซเบอร์ พ.ศ. 2562:** หน้าที่ของหน่วยงานในการป้องกันและรับมือภัยคุกคามไซเบอร์

---

## สรุปการเปลี่ยนแปลงจากการ Revise (v2 → v3)

| หัวข้อ | ก่อน (v2) | หลัง (v3) |
|---|---|---|
| **E-07** | ไม่มี | **เพิ่ม E-07:** Webshell Upload Directory & Self-Identified Bot UA (11 records, 6 IP, `ShellBot 2.0`, `Go-http-client/1.1`, Chrome 108 spoofed) |
| **Risk Statement** | กล่าวถึง PHP shell probing | **เพิ่ม:** "โดยมี User-Agent ที่ระบุตัวเองชัดว่าเป็น bot (`ShellBot 2.0`) และ automation script (`Go-http-client/1.1`) รวมถึง UA ที่ spoof เป็น Chrome 108" |
| **เหตุผล Likelihood** | 5 (คงเดิม) | **5 (คงเดิม)** — เพิ่มน้ำหนักด้วย E-07 แต่ไม่เปลี่ยน |
| **เหตุผล Impact** | 3 | **3 (คงเดิม)** — 404 ทั้งหมด → ไม่ escalate เป็น 4 |
| **Secondary Categories** | 4 หมวด | **4 หมวด (คงเดิม)** — Detection & Visibility ใช้ category ที่มีอยู่ |
| **การวิเคราะห์** | 5 ข้อ | **8 ข้อ** — เพิ่ม "Self-Identified Bot UA", "Automation Script UA", "Spoofed Browser UA", "Upload Directory Probing" |
| **Control Table** | 11 แถว | **15 แถว** — เพิ่ม WAF UA-Based Block (`ShellBot 2.0`), WAF UA-Based Block (`Go-http-client`), WAF UA Spoofing Detection, PHP Execution Prevention in Upload Directory → รวม 15 แถว |
| **ข้อแนะนำ** | 6 ข้อ immediate | **เพิ่ม 2 ข้อ:** (1) Block UA `ShellBot 2.0` / `Go-http-client` ณ WAF; (2) ตรวจ IIS config ว่า PHP execute ใน upload dir

### สรุปการเปลี่ยนแปลงรอบล่าสุด (v3 → v4)

| หัวข้อ | ก่อน (v3) | หลัง (v4) |
|---|---|---|
| **E-08** | ไม่มี | **เพิ่ม E-08:** Joomla template enumeration มากกว่า 80 path (`45.133.7.141`, 2026-01-14 10:02:53–10:03:39) และ WordPress auth-path probing 18 คำขอ จาก 15 IP (`u_ex260111.log`, `u_ex260115.log`) |
| **Evidence Sources** | ไม่มี `result_insecureFileUpload.txt`, `u_ex260111.log`, `u_ex260115.log` | **เพิ่มทั้งสามรายการ** |
| **Likelihood** | 5 | **5 (คงเดิม)** — breadth เพิ่มขึ้นแต่ไม่เปลี่ยนระดับ |
| **Impact** | 3 | **3 (คงเดิม)** — 404 ทั้งหมด ไม่มี successful exploitation |
| **การวิเคราะห์** | 8 ข้อ | **9 ข้อ** — เพิ่ม "Joomla Template Enumeration และ Authentication-Path Probing" |
| **Control Table** | 15 แถว | **16 แถว** — เพิ่ม WAF Block ของ WordPress/Joomla Login & Admin Path |
| **ข้อแนะนำ** | 8 ข้อ immediate | **9 ข้อ** — เพิ่มการ block path authentication ของ CMS ที่ไม่มีอยู่จริง |

---

## บันทึกการรวม B4 เข้า B1 (Merged — v5)

**วันที่:** 2026-10-21 · **สถานะเดิมของ B4:** Provisional, L 3 × I 3 = 9 🟡 Medium

**เหตุผลการรวม:** B4 พิจารณาการจำแนก UA (`ShellBot 2.0`, `Go-http-client/1.1`, Chrome 108 spoofed) ซึ่งเป็นหลักฐานชุดเดียวกับ E-07 ของ B1 อยู่แล้ว การคงไว้แยกจะทำให้ traffic ชุดเดียวกันถูกนับเป็นความเสี่ยงสองรายการ

**หลักฐานที่ย้ายมา**

| Evidence เดิม (B4) | สาระ | สถานะใน B1 |
|---|---|---|
| B4 E-01 | UA `ShellBot 2.0` — IP `220.247.224.162` (2 records) | ครอบคลุมใน E-07 แล้ว |
| B4 E-02 | UA `Go-http-client/1.1` — IP `45.133.7.141` (3 records) | ครอบคลุมใน E-07 แล้ว |
| B4 E-03 | Chrome 108 spoofed — 4 IP (6 records) | ครอบคลุมใน E-07 แล้ว |

**Trigger conditions ที่โอนมาใช้กับ B1**

| Trigger | เงื่อนไข | ผลต่อ B1 |
|---|---|---|
| BT-1 | `ShellBot 2.0` ปรากฏจาก IP มากกว่า 5 ตัว | Likelihood อยู่ในเพดาน 5 แล้ว — บันทึกเป็นหลักฐานเพิ่ม |
| BT-2 | `ShellBot 2.0` ปรากฏร่วมกับ POST upload ที่ได้ 200 | พิจารณา Impact 3 → 4 (ต้องอ้างอิงกับข้อจำกัดใน F6) |
| BT-3 | `Go-http-client` ปรากฏใน POST ที่เป็น workflow รับ input | พิจารณา Impact 3 → 4 |
| BT-4 | `ShellBot 2.0` ปรากฏใน WAF block log | ใช้ประเมิน Control effectiveness ไม่ใช่คะแนน |

**Close criteria:** 30 วันโดยไม่มี trigger ใด ๆ → คง B1 ที่ระดับปัจจุบัน ไม่เปิด risk ใหม่

> รายละเอียดเดิมของ B4 เก็บไว้ที่ `old/b4.provisional.md`
