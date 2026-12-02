# [Code] – [Risk Name]

**Series:** [D / B / T / F / C]  
**Likelihood × Impact:** L [1–5] × I [1–5] = R [1–25] [🟢/🟡/🟠/🔴 ระดับ]  
**Evidence Confidence:** [Low / Medium / High]  
**Affected Asset / System:** [ชื่อระบบหรือ -]  
**Target / Environment:** [Production / UAT / Internal / -]  
**Analysis Date:** [YYYY-MM-DD]  
**Log Range:** [YYYY-MM-DD HH:mm:ss – HH:mm:ss หรือ -]  
**Evidence Sources:** [ชื่อไฟล์ Log, Script และ Output หรือ -]  

## Risk Statement

เนื่องจาก [ช่องโหว่หรือ Control Weakness] อาจทำให้ [Threat/Event] ส่งผลให้
[ผลกระทบต่อข้อมูล ระบบ Workflow หรือองค์กร]

## เหตุผลการให้คะแนน

- **Likelihood [คะแนน]:** [เหตุผลสั้น ๆ จากความถี่ ความต่อเนื่อง และหลักฐาน]
- **Impact [คะแนน]:** [เหตุผลสั้น ๆ จากขอบเขตข้อมูล ระบบ และ Governance]
- **Risk Level:** [สรุปเหตุผลที่ได้ระดับดังกล่าว]

## หมวดหมู่ความเสี่ยง

- **Primary Category:** [เลือก 1 หมวด]
  - [คำอธิบายความเกี่ยวข้อง]
- **Secondary Categories:**
  - **[หมวดรอง]:** [คำอธิบาย]
  - **[หมวดรอง]:** [คำอธิบาย]

## หลักฐาน

### E-01 – [ชื่อหลักฐาน]

**Source:** [ชื่อไฟล์:บรรทัด / Event ID / Output File]
**Timestamp:** [วันและเวลา หรือ -]

**Observed Facts:**
- [สิ่งที่ปรากฏโดยตรงจากหลักฐาน]
- [ค่า Request, Status, IP, URI, Event ID หรือจำนวนเหตุการณ์]

**Security Interpretations:**
- [ความหมายด้านความมั่นคงปลอดภัย]
- [ข้อจำกัดหรือสมมติฐานของการตีความ]

### E-02 – [ชื่อหลักฐาน]

**Source:** [แหล่งหลักฐาน]
**Timestamp:** [วันและเวลา หรือ -]

**Observed Facts:**
- [ข้อเท็จจริง]

**Security Interpretations:**
- [ข้อวิเคราะห์]

## การวิเคราะห์ช่องโหว่และความเสี่ยง

1. **[Weakness/Risk Component]:**
   - **Evidence:** [E-01, E-02]
   - **Analysis:** [ช่องโหว่หรือพฤติกรรมที่พบ]
   - **Potential Impact:** [ผลกระทบที่เป็นไปได้]
   - **Limitation:** [สิ่งที่หลักฐานยังยืนยันไม่ได้ หรือ -]

2. **[Weakness/Risk Component]:**
   - **Evidence:** [E-02]
   - **Analysis:** [รายละเอียด]
   - **Potential Impact:** [รายละเอียด]
   - **Limitation:** [-]

## Control ที่ล้มเหลวหรือไม่เพียงพอ

| Control | สถานะ | หลักฐาน | ช่องว่าง | Related Component |
|---|---|---|---|---|
| [เช่น Rate Limiting] | [Failed / Partial / Not Observed] | [E-01] | [ช่องว่างที่พบ] | WAF |
| [เช่น Access Control] | [Failed / Partial / Unknown] | [E-02] | [ช่องว่างที่พบ] | Web Server |

> `Not Observed` หมายถึงไม่พบการทำงานของ Control จากหลักฐาน  
> `Unknown` หมายถึงข้อมูลไม่เพียงพอ ไม่ใช่การยืนยันว่า Control ไม่มีอยู่
> at least , 7 phases need here, use N/A if not Related
> In "Control", If possible, please refer to related component/equipement, such as Firewall, WAF, Server

## Gap Analysis

- **Category:** [เลือกจาก 5 ประเภทที่กำหนด]
- **Previous Baseline:** [รหัส/วันที่รายงานเดิม หรือ -]
- **Current Observation:** [สิ่งที่พบในรอบนี้]
- **Change:** [เกิดใหม่ / ดีขึ้น / คงเดิม / รุนแรงขึ้น]
- **Rationale:** [เหตุผลสั้น ๆ]

## Cyber Kill Chain Analysis

| Phase | Applicability | Evidence | Analysis |
|---|---|---|---|
| [Reconnaissance, all 7 phases need here] | [Observed / Indicated / Not Determined] | [E-01] | [คำอธิบาย] |

**Progression Assessment:** [พบ/ไม่พบความต่อเนื่องข้ามหลาย Phase]  
**ข้อจำกัด:** [สิ่งที่ยังสรุปไม่ได้จากหลักฐาน]

## ข้อแนะนำ

### Immediate / Short-term (Quick Win)

1. **[มาตรการ]**
   - **Priority:** [Critical / High / Medium / Low]
   - **Owner:** [ทีมรับผิดชอบหรือ -]
   - **Estimated Effort:** [Low / Medium / High]
   - **Verification:** [วิธีตรวจว่าดำเนินการสำเร็จ]

### Long-term / Architectural Fix

1. **[มาตรการระยะยาว]**
   - **Priority:** [Critical / High / Medium / Low]
   - **Owner:** [ทีมรับผิดชอบหรือ -]
   - **Estimated Effort:** [Low / Medium / High]
   - **Verification:** [วิธีทดสอบหลังแก้ไข]

## References

- **[มาตรฐาน]:** [รหัสและชื่อ Control/Technique]
- **[มาตรฐาน]:** [รหัสและชื่อ Control/Technique]