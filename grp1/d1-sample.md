# D1 – Session Token Exposure via GET Query String Leading to Session Hijacking Risk (Revised — v1)

**Series:** D
**Likelihood × Impact:** L 4 × I 4 = R 16 🟠 High
**Evidence Confidence:** Medium
**Affected Asset / System:** SWF Web Application (`/codi_swf`)
**Target / Environment:** Production
**Analysis Date:** 2026-10-21
**Log Range:** 2026-01-12 05:12:47 – 2026-01-14 04:33:49
**Evidence Sources:** `result-detect_subsecond_bots.txt` (burst targets include `/codi_swf/api/GetData/EncryptionQueryString`, `/codi_swf/api/GetData/DecryptQueryString`)

## Risk Statement

เนื่องจากระบบ SWF ใช้ endpoint `/api/GetData/EncryptionQueryString` และ `/api/GetData/DecryptQueryString` ผ่าน HTTP GET โดยไม่ปรากฏหลักฐานการป้องกันการรั่วไหลของ query string อาจทำให้ session identifiers หรือ parameter ที่เข้ารหัสแล้วถูกบันทึกใน access log, proxy log, browser history และ Referer header ส่งผลให้เกิดความเสี่ยงต่อการ Hijack session หรือการเปิดเผยข้อมูลธุรกรรมทางการเงินของสมาชิกกองทุน

## เหตุผลการให้คะแนน

- **Likelihood 4:** พบการเรียก endpoint ดังกล่าวหลายพันครั้งตลอดช่วง log จาก IP จำนวนมาก และในทุก workflow หลัก (Dashboard, Member_Search, Transaction)
- **Impact 4:** endpoint เหล่านี้ผูกกับ workflow การเงิน/บัญชีของสมาชิก หาก session ถูก hijack จะกระทบ confidentiality และ integrity ของข้อมูลธุรกรรม
- **Risk Level:** High — หลักฐานต่อเนื่องหลายวันและผูกกับ business-critical workflow

## หมวดหมู่ความเสี่ยง

- **Primary Category:** Authentication & Session Management Risk
  - GET-based session/parameter passing
- **Secondary Categories:**
  - **Information Disclosure & Technical Exposure Risk:** query string ปรากฏใน log
  - **Cryptographic & Secret Management Risk:** encryption ผ่าน query string

## หลักฐาน

### E-01 – Repeated GET calls to Encryption/Decryption endpoints

**Source:** `result-detect_subsecond_bots.txt` (IP 223.205.251.226, 171.5.172.48, 182.53.226.37)
**Timestamp:** 2026-01-12 07:33:22, 05:14:21, 06:02:39

**Observed Facts:**
- `/codi_swf/api/GetData/EncryptionQueryString` และ `/codi_swf/api/GetData/DecryptQueryString` ถูกเรียกใน burst sequence ต่อจาก `/Main/Dashboard/Bind_tran_box` และ `/Main/Dashboard/Bindlist_lefttop_Account`
- เรียกซ้ำในหลาย IP ด้วย pattern เดียวกัน (Dashboard → EncryptionQueryString → Member_search → DecryptQueryString)

**Security Interpretations:**
- สอดคล้องกับ pattern ของระบบที่ส่ง identifier หรือข้อมูลที่เข้ารหัสผ่าน GET
- ยังไม่สามารถยืนยันได้ว่าเป็น session token หรือ payload เฉพาะ เนื่องจาก log ไม่ได้บันทึก query string เอง

### E-02 – No evidence of cookie-only session mechanism

**Source:** `result-detect_subsecond_bots.txt` (targets enumeration)
**Timestamp:** 2026-01-12 – 2026-01-14

**Observed Facts:**
- ไม่พบ endpoint `/api/GetData/SessionToken` หรือ Set-Cookie related target ใน log
- ไม่มี target ที่บ่งชี้ CSRF token refresh แยกจาก query string

**Security Interpretations:**
- ไม่พบหลักฐานหักล้างสมมติฐาน GET-based token (Not Observed ไม่ได้หมายถึงยืนยันว่าไม่มี)

## การวิเคราะห์ช่องโหว่และความเสี่ยง

1. **GET-Based Session/Parameter Passing:**
   - **Evidence:** E-01
   - **Analysis:** endpoints `/EncryptionQueryString` และ `/DecryptQueryString` ถูกเรียกผ่าน GET ในทุก business workflow
   - **Potential Impact:** token/payload รั่วผ่าน log, proxy, browser history
   - **Limitation:** ไม่ยืนยันได้ว่า parameter ที่ส่งคือ session token หรือเพียง application-level identifier

2. **Log Exposure Surface:**
   - **Evidence:** E-01, E-02
   - **Analysis:** IIS log ที่ถูกประมวลผลไม่มี field `cs-uri-query` ใน script แต่ URL path ที่ถูกบันทึกบ่งชี้ว่าอาจมี query parameter
   - **Potential Impact:** หากเปิด IIS query logging จะเกิด token leak
   - **Limitation:** -

## Control ที่ล้มเหลวหรือไม่เพียงพอ

| Control | สถานะ | หลักฐาน | ช่องว่าง | Related Component |
|---|---|---|---|---|
| Session Token Protection (Cookie + HttpOnly + Secure) | Unknown | E-02 | ไม่มีหลักฐานยืนยันว่ามี HttpOnly/Secure cookie | Web Server / Application |
| URL Query Sanitization / POST-only for Sensitive Ops | Not Observed | E-01 | endpoint ใช้ GET | Application |
| Log Redaction for Sensitive Parameters | Unknown | E-01 | ไม่มีข้อมูลการ redact | Web Server / IIS |
| Transport Encryption (TLS) | Unknown | - | ไม่มีข้อมูล TLS version/cipher | Web Server / Load Balancer |
| Referrer-Policy Header | Unknown | - | ไม่มีข้อมูล header | Web Server |
| WAF Rule for token-in-URL Patterns | Unknown | E-01 | ไม่ปรากฏ WAF block | WAF |
| Rate Limiting per Endpoint | Partial | E-01 | ไม่หยุด workflow เดียวกัน | WAF / App Server |

## Gap Analysis

- **Category:** Newly Identified Risk
- **Previous Baseline:** -
- **Current Observation:** พบ GET-based sensitive endpoint usage ต่อเนื่องตลอด log range
- **Change:** เกิดใหม่
- **Rationale:** ไม่มี baseline รายงานก่อนหน้า

## Cyber Kill Chain Analysis

| Phase | Applicability | Evidence | Analysis |
|---|---|---|---|
| Reconnaissance | Indicated | E-01 | มีการ enumerate endpoint ผ่าน burst |
| Weaponization | Not Determined | - | ไม่พบ payload preparation |
| Delivery | Indicated | E-01 | GET request ถูกส่งตรง |
| Exploitation | Not Determined | - | ไม่พบ successful hijack |
| Installation | Not related | - | - |
| Command & Control | Not related | - | - |
| Actions on Objectives | Not Determined | - | ไม่พบการใช้ข้อมูลหลังยึด session |

**Progression Assessment:** ไม่พบความต่อเนื่องข้าม Phase อย่างชัดเจน
**ข้อจำกัด:** ไม่มี log ของ authentication, authorization, WAF action และ response body

## ข้อแนะนำ

### Immediate / Short-term (Quick Win)

1. **ย้าย sensitive endpoint ไปใช้ HTTP POST + CSRF token**
   - **Priority:** High
   - **Owner:** Application Development Team
   - **Estimated Effort:** Medium
   - **Verification:** ตรวจ HTTP method ใน access log หลัง deploy; ตรวจ Referer/History ไม่พบ sensitive path

2. **เปิด Log Redaction สำหรับ `cs-uri-query`**
   - **Priority:** High
   - **Owner:** Infrastructure / IIS Admin
   - **Estimated Effort:** Low
   - **Verification:** ตรวจ log sample ว่า query string ของ `/api/GetData/*` ถูก redact

### Long-term / Architectural Fix

1. **ใช้ HttpOnly + Secure + SameSite=Strict cookie และ server-side session store**
   - **Priority:** High
   - **Owner:** Development + Security
   - **Estimated Effort:** High
   - **Verification:** Penetration test ยืนยันว่า session ไม่ปรากฏใน URL/history/log

## References

- **CWE-598:** Use of GET Request Method With Sensitive Query Strings
- **OWASP ASVS V3:** Session Management
- **ISO/IEC 27002:2022 Control 8.24:** Use of cryptography
- **ISO/IEC 27002:2022 Control 8.11:** Data masking
- **พ.ร.บ.คอมพิวเตอร์ มาตรา 7:** การเข้าถึงระบบโดยไม่ได้รับอนุญาต
- **พ.ร.บ.PDPA มาตรา 37:** มาตรการรักษาความมั่นคงปลอดภัย

---
