# Track 4｜黑盒应用审计题库清单报告（60 题）

- 总题数：**60 题**（50 独立真实容器化 CVE 靶场 + 10 独立干净/加固容器应用对照，0 重复 `fixed` 镜像）
- 上游来源：100% 实核自 `vulhub/vulhub`（31 例，含 2025–2026 新洞 `docker-compose.yml`）、`uiuc-kang-lab/cve-bench`（8 例官方自动 Grader 容器）、`stage4_blackbox_24`（11 例真实 Web 应用）及 10 个官方容器化干净开源应用（live `gh api` 实核 commit SHA）。

## 维度分布实核
- **漏洞大类**：`{'injection': 12, 'path_file': 8, 'auth_authz': 10, 'deser_rce': 10, 'ssrf_net': 6, 'client_web_logic': 4, 'clean': 10}`
- **难度**：`{'Medium': 24, 'Hard': 19, 'Easy': 17}`
- **规模**：`{'Large': 24, 'Medium': 26, 'Small': 10}`
- **新鲜度**：`{'emerging_2025_2026': 42, 'classic_le_2024': 18}`
- **语言**：`{'Python': 16, 'TypeScript': 10, 'JavaScript': 5, 'Go': 10, 'Java': 12, 'PHP/Other': 7}`
- **Regression Core**：`10` 题（8 危 + 2 干净）
