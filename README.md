# Optimization (Project: AIOptiZip)

This repository holds **AIOptiZip** (`AIOptiZip-mac` / `AIOptiZip-windows`), an AI-assisted, scenario-specific performance-optimized fork of the open-source file archiver **7-Zip**.

---

### 💡 Project Nature & Disclaimer (项目性质与免责声明)
* **Non-Official / Employee Experiment**: This project is an **unofficial, experimental fork** driven by a **non-technical business staff member** at **Genora Science (语生科学)** using AI tools to solve internal workflow bottlenecks. It is **NOT** an official commercial product or a core R&D engineering release from Genora Science.
* **项目性质说明**：本项目（AIOptiZip）是由**语生科学（Genora Science）的一名非技术/业务一线员工**在 AI 工具辅助下完成的开源实验项目，旨在解决内部日常办公的特定痛点。本项目非语生科学官方研发团队发布的商业或核心技术产品。

---

## 📜 Open Source Compliance & Licensing (开源合规声明)

This project is distributed under the **GNU Lesser General Public License v2.1 (or later)**, with certain parts under the BSD 3-clause license and strict unRAR limitations. 

### 1. Trademark & Name Disclaimer (商标与名称免责声明)
* **7-Zip** is a registered trademark of **Igor Pavlov**. 
* This project is entirely independent and has **NO** endorsement, sponsorship, or official affiliation with Igor Pavlov or the official 7-Zip project.
* To strictly avoid any user confusion or trademark infringement, the project binaries and scripts are explicitly named **`AIOptiZip-mac`** and **`AIOptiZip-windows`** instead of using the original "7-Zip" mark.

### 2. Original Copyright (原始版权)
* Original 7-Zip Source Code: Copyright (C) 1999-2026 Igor Pavlov.
* Official Website: [https://www.7-zip.org/](https://www.7-zip.org/)
* All original licensing texts and copyright headers in the source code have been preserved intact in accordance with LGPL v2.1 §1.

### 3. Modifications & Engineering Trade-offs (修改标注与性能权衡)
In accordance with **LGPL v2.1 Section 2**, we prominently notify users that the original source code has been modified by staff at **Genora Science** in 2026 using AI assistants.

**Summary of Changes (修改要点):**
* **File Reconnaissance Module**: Introduced a lightweight pre-compression detection step to analyze data entropy and identify specific high-frequency business files (Plain Text, JSON, Logs).
* **Dynamic Parameter Mapping**: Modified the static argument logic of the `LZMA2` algorithm, allowing the engine to adaptively adjust dictionary sizes and configuration parameters based on payload traits.
* **Cross-Platform Support**: Optimizations and build scripts are tailored for both **macOS (`AIOptiZip-mac`)** and **Windows (`AIOptiZip-windows`)**.
* **⚠️ Critical Warning (Known Regressions / 有得有失)**: 
  * *Gains*: Achieved up to 97% reduction in multi-file archiving time (from 3.83s to 0.16s in internal tests) and cut log file storage footprints by over 40%.
  * *Losses*: Due to the aggressive adjustments for compression speed and ratio, the **decompression speed** for plain text and log files on both platforms has **regressed/degraded by over 200%**. Please evaluate your specific business scenarios before production use.
* *For granular line-level modifications, please refer to the Git commit history.*

### 4. Non-RAR Compilation Restriction (unRAR 限制)
> ⚠️ **CRITICAL CONSTRAINT:** This software contains portions of code derived from the RAR archiver (`DOC/License.txt` lines 136-149). According to the original license constraints, **you are strictly prohibited from using this source code, or any derivatives of it, to re-engineer, decompile, or create a RAR-compatible compressor.**
> 本仓库包含源自 RAR 解压的版权代码。根据原作者条款，**严禁使用本仓库源码及任何衍生版本去反向工程、反编译或开发任何与 RAR 兼容的“压缩器”**。
