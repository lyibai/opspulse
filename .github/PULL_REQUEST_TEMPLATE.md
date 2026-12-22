## 改动说明 / Summary

<!-- 改了什么、为什么 / What changed and why -->

## 影响范围 / Scope

- [ ] 数据库或配置变更（如有，写明升级与回退方式）/ Database or configuration change (describe upgrade and rollback)
- [ ] 界面文字变更（已在 `i18n/en.tsv` 补英文并运行 `python3 tools/build_i18n.py`）/ UI text change (English added, `lang-en.js` rebuilt)
- [ ] 文档已更新（`docs/zh`、`docs/en`、`CHANGELOG.md`）/ Documentation updated

## 测试 / Testing

<!-- 运行了哪些测试，结果如何；见 tests/README.md / Which tests were run and their results -->

- [ ] `python3 tools/check_text.py` 结果为 `clean`
- [ ] 不包含密码、令牌、私钥、内网地址或测试产物（如 `tests/last_sbom.json`、`dist/`）/ No secrets, internal addresses or test artefacts
