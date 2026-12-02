# งานกลุ่มที่ 1 (Group Work 1): การวิเคราะห์ความเสี่ยงจาก IIS Log

**รายวิชา:** Introduction to CyberSecurity
**กลุ่มเป้าหมาย:** นักศึกษาวิศวกรรมคอมพิวเตอร์ ชั้นปีที่ 2
**รูปแบบ:** งานกลุ่ม (แนะนำกลุ่มละ 3–4 คน)
**คะแนนเต็ม:** 15 คะแนน
**กำหนดส่ง:** [ระบุวันที่]

---

## 1. วัตถุประสงค์การเรียนรู้

เมื่อสิ้นสุดงานกลุ่มนี้ นักศึกษาสามารถ:

1. วิเคราะห์ log ของเว็บเซิร์ฟเวอร์ (IIS) เพื่อระบุพฤติกรรมที่น่าสงสัยและช่องโหว่ด้านความมั่นคงปลอดภัย
2. เขียนรายงานความเสี่ยง (Risk Report) ตามแม่แบบที่กำหนด โดยแยกแยะข้อเท็จจริง (Observed Facts) ออกจากข้อตีความ (Security Interpretation) ได้อย่างถูกต้อง
3. ประเมินระดับความเสี่ยงด้วย Likelihood × Impact ตามเกณฑ์ที่กำหนด
4. เชื่อมโยงความเสี่ยงกับกรอบมาตรฐานสากล (ISO/IEC 27002:2022, MITRE ATT&CK, CWE, OWASP) และกฎหมายไทย (พ.ร.บ.คอมพิวเตอร์, พ.ร.บ.ไซเบอร์, PDPA)
5. จัดทำ Risk List ที่รวบรวมและจัดลำดับความเสี่ยงทั้งหมดอย่างเป็นระบบ

---

## 2. ข้อมูลนำเข้าและแหล่งอ้างอิง

| รายการ | ตำแหน่งใน OneDrive |
|--------|---------------------|
| ไฟล์ IIS Log | `onedrive/log/ORG1-APP1/` |
| แม่แบบรายงานความเสี่ยง | `onedrive/homework/grp1/risk_template-v2.md` |
| คำอธิบายแม่แบบ | `onedrive/homework/grp1/คำอธิบายRiskTemplate.txt` |
| ตัวอย่าง Risk Report | `onedrive/homework/grp1/` (เช่น `d1.md`, `b1.md`) |
| ตัวอย่าง Risk List | `onedrive/homework/grp1/` |

> **หมายเหตุ:** นักศึกษาต้องอ่าน `คำอธิบายRiskTemplate.txt` อย่างละเอียดก่อนเริ่มเขียนรายงาน เพราะแม่แบบมีข้อกำหนดเฉพาะหลายประการ (การตั้งชื่อ, การให้คะแนน, สถานะของ Control, Cyber Kill Chain 7 ระยะ ฯลฯ)

---

## 3. สิ่งที่ต้องส่ง (Deliverables)

นักศึกษาต้องส่งไฟล์ทั้งหมดในโฟลเดอร์ OneDrive ของกลุ่ม:

```
OneDrive/IntroCybersecurity/GRP1/<GroupID>_<Members>/
│
├── 00_GROUP_INFO.md              # ข้อมูลกลุ่ม สมาชิก และการแบ่งงาน
├── RiskList.md                   # รายการความเสี่ยงทั้งหมด (อย่างน้อย 10 รายการ)
├── risks/
│   ├── <CODE>-01.md              # รายงานความเสี่ยงรายการที่ 1
│   ├── <CODE>-02.md              # รายงานความเสี่ยงรายการที่ 2
│   ├── ...
│   └── <CODE>-10.md              # รายงานความเสี่ยงรายการที่ 10 (ขั้นต่ำ)
│
├── evidence/                     # (ถ้ามี) script หรือ output ที่ใช้วิเคราะห์
│   ├── analyze_*.py
│   └── result_*.txt
│
└── GRP1_ANSWER_TEMPLATE.json     # ไฟล์สรุปสำหรับ AI ประเมิน (ดูข้อ 6)
```

---

## 4. ข้อกำหนดของเนื้อหา

### 4.1 Risk Report (ขั้นต่ำ 10 รายการ)

แต่ละรายงานต้อง:

1. ใช้แม่แบบ `risk_template-v2.md` **ครบทุกหัวข้อ** ได้แก่
   - Header (Code, Series, L×I=R, Evidence Confidence, Affected Asset, Target, Analysis Date, Log Range, Evidence Sources)
   - Risk Statement
   - เหตุผลการให้คะแนน (Likelihood / Impact / Risk Level)
   - หมวดหมู่ความเสี่ยง (Primary + Secondary)
   - หลักฐาน (E-01, E-02, ...)
   - การวิเคราะห์ช่องโหว่และความเสี่ยง
   - Control ที่ล้มเหลวหรือไม่เพียงพอ (**อย่างน้อย 7 แถว** ระบุ Related Component เช่น Firewall, WAF, IIS, Application)
   - Gap Analysis
   - Cyber Kill Chain Analysis (**ครบทั้ง 7 ระยะ**)
   - ข้อแนะนำ (Immediate + Long-term)
   - References (ต้องอ้างอิง ISO/IEC 27002:2022 และกฎหมายไทยอย่างน้อย 1 รายการ)

2. ตั้งชื่อตามรูปแบบ: `[Weakness/Behavior] resulting in [Security Impact]`

3. แยก **Observed Facts** ออกจาก **Security Interpretations** อย่างชัดเจน — ห้ามสรุปเกินหลักฐาน

4. ใช้ **Series หลักเพียง 1 ตัว** ต่อรายงาน (D / B / T / F / C)

5. **ต้องมีความหลากหลาย** ของ Series — ต้องมีอย่างน้อย 3 Series ที่แตกต่างกันใน 10 รายงาน

### 4.2 Risk List

Risk List ต้องมีข้อมูลอย่างน้อย:

| Field | คำอธิบาย |
|-------|----------|
| Code | รหัสความเสี่ยง เช่น B1, D1, T1 |
| Risk Name | ชื่อความเสี่ยงตามรูปแบบที่กำหนด |
| Series | D / B / T / F / C |
| L | Likelihood (1–5) |
| I | Impact (1–5) |
| R | L × I |
| Risk Level | 🟢 / 🟡 / 🟠 / 🔴 |
| Primary Category | หมวดหมู่หลัก |
| Evidence Confidence | Low / Medium / High |
| Affected Component | ระบบ/อุปกรณ์ที่เกี่ยวข้อง |
| Short Summary | สรุปสั้น 1–2 ประโยค |
| Related ISO 27002 Control | รหัส Control |

พร้อมจัดเรียงตามระดับความเสี่ยงจากสูงไปต่ำ (Critical → High → Medium → Low)

---

## 5. Rubric การให้คะแนน (15 คะแนน)

### 5.1 ตารางสรุป

| หมวด | รายการประเมิน | คะแนน |
|------|---------------|-------|
| **A. ความครบถ้วนของจำนวน (2)** | มี Risk Report ≥ 10 รายการ และ Risk List ครบถ้วน | 2 |
| **B. คุณภาพของ Risk Report (6)** | โครงสร้างครบทุกหัวข้อตามแม่แบบ + การแยก Fact/Interpretation + การให้คะแนน L×I + Kill Chain ครบ 7 ระยะ + Control Table ≥ 7 แถว | 6 |
| **C. ความถูกต้องทางเทคนิค (3)** | หลักฐานสอดคล้องกับ log จริง + การตีความไม่เกินหลักฐาน + การอ้างอิงมาตรฐานถูกต้อง | 3 |
| **D. ความหลากหลายและคุณภาพของ Risk List (2)** | Risk List ครบ field + จัดเรียงถูกต้อง + มี Series หลากหลาย ≥ 3 | 2 |
| **E. การอ้างอิงมาตรฐานและกฎหมาย (1)** | ทุกรายงานอ้างอิง ISO/IEC 27002:2022 และกฎหมายไทยที่เกี่ยวข้อง | 1 |
| **F. ความเป็นระเบียบและคุณภาพการนำเสนอ (1)** | การตั้งชื่อไฟล์ การจัดโครงสร้าง การสะกดคำ ภาษาไทย/อังกฤษสม่ำเสมอ | 1 |
| **รวม** | | **15** |

### 5.2 เกณฑ์ละเอียด

#### A. ความครบถ้วนของจำนวน (2 คะแนน)

| ระดับ | เกณฑ์ | คะแนน |
|-------|-------|-------|
| ดีเยี่ยม | มี Risk Report ≥ 10 รายการ และ Risk List ครบถ้วนทุก field | 2 |
| ดี | มี 8–9 รายการ หรือ Risk List ขาด 1–2 field | 1.5 |
| พอใช้ | มี 6–7 รายการ หรือ Risk List ขาด 3–4 field | 1 |
| ต้องปรับปรุง | มี < 6 รายการ หรือไม่มี Risk List | 0–0.5 |

#### B. คุณภาพของ Risk Report (6 คะแนน)

ประเมิน **ต่อรายงาน** แล้วเฉลี่ย:

| องค์ประกอบ | คะแนนต่อรายงาน | เกณฑ์ |
|-----------|----------------|-------|
| โครงสร้างครบทุกหัวข้อ | 0.2 | ครบทุกหัวข้อในแม่แบบ |
| Risk Statement ชัดเจน | 0.1 | ระบุช่องโหว่ → เหตุการณ์ → ผลกระทบ |
| เหตุผล L×I สอดคล้องกับหลักฐาน | 0.1 | มีเหตุผลอ้างอิง evidence |
| Evidence แยก Fact/Interpretation | 0.1 | ไม่สรุปเกินหลักฐาน |
| Control Table ≥ 7 แถว + Related Component | 0.1 | ระบุ Firewall/WAF/IIS/App |
| Kill Chain ครบ 7 ระยะ | 0.1 | ทุกระยะมี Applicability + Evidence |
| ข้อแนะนำ Immediate + Long-term | 0.1 | มี Priority, Owner, Effort, Verification |
| Gap Analysis ถูกต้อง | 0.05 | ระบุ Category ถูกต้อง |
| References ครบ | 0.05 | ISO 27002 + กฎหมายไทย |
| **รวมต่อรายงาน** | **1.0** | |
| **รวม 6 คะแนน** | | คิดจาก 6 รายงานแรกที่สมบูรณ์ที่สุด (รายงานที่ 7–10 เป็นโบนัสหรือใช้แทนกรณีไฟล์เสีย) |

> **หมายเหตุ:** หากรายงานใดขาดหัวข้อสำคัญ (เช่น ไม่มี Kill Chain หรือ Control Table) ให้ 0 ในส่วนนั้น

#### C. ความถูกต้องทางเทคนิค (3 คะแนน)

| ระดับ | เกณฑ์ | คะแนน |
|-------|-------|-------|
| ดีเยี่ยม | หลักฐานตรงกับ log จริง ≥ 90% และการตีความไม่เกินหลักฐานทุกรายงาน | 3 |
| ดี | หลักฐานตรงกับ log จริง 70–89% หรือมี 1–2 รายงานที่ตีความเกินหลักฐาน | 2 |
| พอใช้ | หลักฐานตรงกับ log จริง 50–69% หรือมี 3–4 รายงานที่ตีความเกินหลักฐาน | 1 |
| ต้องปรับปรุง | หลักฐานไม่ตรงกับ log หรือตีความเกินหลักฐานเกือบทุกรายงาน | 0–0.5 |

**ตัวอย่างการตีความเกินหลักฐาน (หักคะแนน):**
- กล่าวว่า "ผู้โจมตีขโมยข้อมูลสำเร็จ" ทั้งที่ log แสดงเพียง 404
- กล่าวว่า "ระบบถูก compromise" ทั้งที่ไม่มีหลักฐาน successful exploitation
- ระบุ UA ว่าเป็น "แฮกเกอร์" ทั้งที่ UA เป็น Chrome ปกติ

#### D. ความหลากหลายและคุณภาพของ Risk List (2 คะแนน)

| ระดับ | เกณฑ์ | คะแนน |
|-------|-------|-------|
| ดีเยี่ยม | ครบทุก field, จัดเรียงถูกต้อง, มี Series หลากหลาย ≥ 4, มี Related ISO Control | 2 |
| ดี | ครบทุก field, จัดเรียงถูกต้อง, มี Series 3 ตัว | 1.5 |
| พอใช้ | ขาด 1–2 field หรือมี Series 2 ตัว | 1 |
| ต้องปรับปรุง | ขาดหลาย field หรือมี Series เดียว | 0–0.5 |

#### E. การอ้างอิงมาตรฐานและกฎหมาย (1 คะแนน)

| ระดับ | เกณฑ์ | คะแนน |
|-------|-------|-------|
| ดีเยี่ยม | ทุกรายงานอ้างอิง ISO/IEC 27002:2022 + กฎหมายไทย + มาตรฐานเทคนิค (CWE/MITRE/OWASP) | 1 |
| ดี | ทุกรายงานอ้างอิง ISO 27002 + กฎหมายไทย แต่ขาดมาตรฐานเทคนิคบางรายงาน | 0.75 |
| พอใช้ | บางรายงานขาดการอ้างอิง ISO หรือกฎหมายไทย | 0.5 |
| ต้องปรับปรุง | ขาดการอ้างอิงมาตรฐานหรือกฎหมายเป็นส่วนใหญ่ | 0–0.25 |

#### F. ความเป็นระเบียบและคุณภาพการนำเสนอ (1 คะแนน)

| ระดับ | เกณฑ์ | คะแนน |
|-------|-------|-------|
| ดีเยี่ยม | ตั้งชื่อไฟล์ถูกต้อง, โครงสร้างโฟลเดอร์ครบ, ภาษาสม่ำเสมอ, ไม่มีคำผิด | 1 |
| ดี | มีข้อบกพร่องเล็กน้อย 1–2 จุด | 0.75 |
| พอใช้ | มีข้อบกพร่อง 3–4 จุด | 0.5 |
| ต้องปรับปรุง | โครงสร้างไม่ถูกต้อง หรือมีข้อบกพร่องมาก | 0–0.25 |

---

## 6. Template สำหรับส่งคำตอบ (AI-Evaluable)

เพื่อให้ AI สามารถประเมินคะแนนได้อย่างรวดเร็วและเป็นมาตรฐาน นักศึกษาต้องกรอกไฟล์ **`GRP1_ANSWER_TEMPLATE.json`** ควบคู่กับการส่งรายงาน Markdown

### 6.1 `GRP1_ANSWER_TEMPLATE.json`

```json
{
  "group_id": "GRP1-<XX>",
  "members": [
    {"student_id": "65010001", "name": "สมชาย ใจดี", "role": "leader / analyst"},
    {"student_id": "65010002", "name": "Jane Doe", "role": "evidence collector"},
    {"student_id": "65010003", "name": "อารีย์ สุขใจ", "role": "report writer"}
  ],
  "submission_date": "YYYY-MM-DD",
  "log_source": "onedrive/log/ORG1-APP1/",
  "total_risk_reports": 10,
  "risk_list_file": "RiskList.md",
  "risks": [
    {
      "code": "B1",
      "file": "risks/B1.md",
      "risk_name": "Unauthenticated Automated Enumeration of Application Endpoints Leading to Reconnaissance Exposure",
      "series": "B",
      "likelihood": 5,
      "impact": 3,
      "risk_score": 15,
      "risk_level": "🟠 High",
      "evidence_confidence": "High",
      "primary_category": "Application Abuse / Automated Reconnaissance & Scraper Activity",
      "secondary_categories": ["Detection & Visibility", "Network & Traffic Behavior Risk"],
      "affected_component": ["WAF", "IIS", "Application"],
      "control_table_rows": 16,
      "kill_chain_phases_covered": 7,
      "gap_analysis_category": "Newly Identified Risk",
      "references": {
        "iso_27002": ["8.20", "8.21", "8.22", "8.23", "8.26"],
        "thai_law": ["พ.ร.บ.คอมพิวเตอร์ มาตรา 5, 7", "พ.ร.บ.ไซเบอร์ พ.ศ. 2562"],
        "technical": ["MITRE ATT&CK T1595", "CWE-200", "OWASP ASVS V1"]
      },
      "recommendations_immediate": 9,
      "recommendations_long_term": 6,
      "fact_interpretation_separated": true,
      "overclaiming_flags": []
    }
  ],
  "self_assessment": {
    "completeness_A": 2,
    "report_quality_B": 6,
    "technical_accuracy_C": 3,
    "risk_list_quality_D": 2,
    "references_E": 1,
    "presentation_F": 1,
    "total": 15,
    "notes": "อธิบายจุดเด่นและจุดที่ต้องปรับปรุงของกลุ่ม"
  },
  "integrity_declaration": "ข้าพเจ้าขอรับรองว่างานนี้เป็นผลงานของกลุ่ม ไม่มีการคัดลอกจากกลุ่มอื่น และได้อ้างอิงแหล่งข้อมูลอย่างถูกต้อง",
  "signed_by": ["65010001", "65010002", "65010003"]
}
```

### 6.2 คำแนะนำการกรอก

- **`risks[]`** ต้องมีอย่างน้อย 10 รายการ ตรงกับไฟล์ใน `risks/`
- **`control_table_rows`** นับจำนวนแถวในตาราง Control (ไม่นับหัวตาราง)
- **`kill_chain_phases_covered`** ต้องเป็น 7 (ครบทุกระยะ) จึงจะได้คะแนนเต็ม
- **`overclaiming_flags`** ใส่ข้อความสั้น ๆ หากกลุ่มตระหนักว่ามีการตีความเกินหลักฐานในรายงานนั้น เช่น `["E-02 ระบุว่า 'ถูกโจมตีสำเร็จ' แต่หลักฐานเป็น 404"]`
- **`self_assessment`** เป็นการประเมินตนเองของกลุ่ม AI จะใช้เป็นข้อมูลเปรียบเทียบกับการประเมินจริง

---

## 7. AI Evaluation Prompt Template

อาจารย์หรือผู้ตรวจสามารถใช้ prompt นี้กับ AI เพื่อประเมินคะแนนอย่างรวดเร็ว:

```
You are an automated grader for a CyberSecurity group assignment.
Input:
- GRP1_ANSWER_TEMPLATE.json (student submission)
- Risk report files referenced in the JSON (risks/*.md)
- RiskList.md
- The original template: risk_template-v2.md
- The template guide: คำอธิบายRiskTemplate.txt
- The IIS logs in onedrive/log/ORG1-APP1/

Grading rubric (15 points):
A. Completeness (2): ≥10 reports + complete RiskList
B. Report Quality (6): all template sections present, Fact/Interpretation separated, L×I justified, Kill Chain 7 phases, Control Table ≥7 rows
C. Technical Accuracy (3): evidence matches actual logs, no overclaiming
D. RiskList Quality (2): all fields, sorted, ≥3 distinct Series
E. References (1): ISO 27002 + Thai law + technical standard in each report
F. Presentation (1): naming, structure, language consistency

For each criterion:
1. State the score (0–max) with evidence.
2. For criterion B, evaluate the first 6 complete reports and average.
3. For criterion C, spot-check at least 3 evidence claims against the logs.
4. Flag any overclaiming (e.g., "successful compromise" without evidence).
5. Detect missing template sections and deduct proportionally.

Output JSON:
{
  "group_id": "...",
  "scores": {"A": x, "B": x, "C": x, "D": x, "E": x, "F": x},
  "total": x,
  "evidence_notes": "...",
  "overclaiming_flags": [...],
  "missing_sections": [...],
  "recommendation": "pass / needs revision / fail"
}
```

---

## 8. เกณฑ์การผ่านและนโยบายIntegrity

- **ผ่าน:** คะแนนรวม ≥ 9/15 และได้คะแนนหมวด C (ความถูกต้องทางเทคนิค) ≥ 1.5/3
- **ต้องแก้ไข:** คะแนนรวม 6–8.9 หรือหมวด C < 1.5
- **ไม่ผ่าน:** คะแนนรวม < 6 หรือพบการคัดลอก

**นโยบาย Integrity:**
- การคัดลอกจากกลุ่มอื่นหรือจากตัวอย่าง (`d1.md`, `b1.md`) โดยไม่ปรับให้เข้ากับ log จริงของ `ORG1-APP1` ถือเป็นการทุจริต → **0 คะแนน**
- ตัวอย่าง `d1.md` และ `b1.md` ใช้เป็น **แนวทางรูปแบบ** เท่านั้น เนื้อหาต้องมาจาก log ของกลุ่มเอง
- การกล่าวอ้างว่า "ถูกโจมตีสำเร็จ" โดยไม่มีหลักฐาน (เช่น 404 ทั้งหมด) ถือเป็น **overclaiming** → หักคะแนนหมวด C
- ทุกคนในกลุ่มต้องลงนามใน `integrity_declaration`

---

## 9. กำหนดการและขั้นตอนการส่ง

2 สัปดาห์

---

## 10. เอกสารอ้างอิงสำหรับนักศึกษา

1. `risk_template-v2.md` — แม่แบบรายงานความเสี่ยง
2. `คำอธิบายRiskTemplate.txt` — คำอธิบายและเกณฑ์การให้คะแนน
3. ตัวอย่าง `d1.md`, `b1.md` — ตัวอย่างรูปแบบรายงาน (ห้ามคัดลอกเนื้อหา)
4. ISO/IEC 27002:2022 — Information security controls
5. MITRE ATT&CK — https://attack.mitre.org
6. CWE — https://cwe.mitre.org
7. OWASP ASVS — https://owasp.org/www-project-application-security-verification-standard
8. พ.ร.บ.คอมพิวเตอร์ พ.ศ. 2550 (แก้ไข 2560), พ.ร.บ.ไซเบอร์ พ.ศ. 2562, พ.ร.บ.PDPA พ.ศ. 2562

---

## ภาคผนวก: Checklist สำหรับนักศึกษาก่อนส่ง

```
[ ] มี Risk Report ≥ 10 รายการ ในโฟลเดอร์ risks/
[ ] ทุกรายงานใช้แม่แบบ risk_template-v2.md ครบทุกหัวข้อ
[ ] ทุกรายงานมี Control Table ≥ 7 แถว พร้อม Related Component
[ ] ทุกรายงานมี Cyber Kill Chain ครบ 7 ระยะ
[ ] ทุกรายงานมี Gap Analysis พร้อม Category ถูกต้อง
[ ] ทุกรายงานมี References: ISO/IEC 27002:2022 + กฎหมายไทย + มาตรฐานเทคนิค
[ ] ทุกรายงานแยก Observed Facts / Security Interpretations ชัดเจน
[ ] Risk List ครบทุก field และจัดเรียงตามระดับความเสี่ยง
[ ] มี Series หลากหลาย ≥ 3 ตัวใน 10 รายงาน
[ ] GRP1_ANSWER_TEMPLATE.json กรอกครบทุก field
[ ] integrity_declaration ลงนามโดยสมาชิกทุกคน
[ ] ตั้งชื่อไฟล์และโฟลเดอร์ถูกต้องตามที่กำหนด
```