# Honeytool launch copy (paste-ready)

## 发布顺序

1. PyPI 先上线（博客和 HN 里要能 `uvx honeytool`，不然流量浪费）
2. GitHub Release v0.2.0（触发 PyPI 自动发布，见下）
3. Show HN（工作日美东上午 8-10 点发效果最好）
4. dev.to 全文转载博客，canonical 指回 GitHub
5. X 线程 + demo.gif
6. Reddit r/mcp、r/LocalLLaMA（间隔几天，别同一天刷屏）

## PyPI 上线（一次性，约 5 分钟）

包名 honeytool 在 PyPI 上没查到现有项目，大概率可用，注册时确认。

1. pypi.org 注册账号，开 2FA
2. 登录后 Account settings -> Publishing -> Add a new pending publisher：
   - PyPI Project Name: `honeytool`
   - Owner: `Qizhaolouis`
   - Repository name: `honeytool`
   - Workflow name: `publish.yml`
   - Environment name: `pypi`
3. GitHub 仓库 -> Releases -> Draft a new release，tag `v0.2.0`，Publish
4. Actions 里的 publish workflow 会用 OIDC 自动上传，不需要存 token
5. 验证：`uvx honeytool --version`

## Show HN

Title（80 字符内）:

Show HN: Honeytool – poisoned MCP tools that catch hijacked AI agents

URL: https://github.com/Qizhaolouis/honeytool

First comment（发完立刻自己贴）:

Hi HN. I build production multi-agent systems (LangGraph, MCP, RAG) by
day. After studying ARTEX, the multi-agent pentest framework attackers
adopted last year, two things stuck with me: its planner trusts the
facts in its shared exploration graph, and it moves too fast for manual
response (crown-jewel secret in ~2 minutes in Upwind's lab run).

Honeytool is the defensive mirror. It wraps your MCP server and injects
inert, high-value-looking tools (read_prod_secrets, export_customer_pii,
run_shell, assume_backup_admin_role) next to the real ones. A legitimate
agent never calls them. A hijacked agent does, and that call is
deterministic proof of compromise, not a classifier score. The session
freezes inside the same tool call, decoy responses plant canary
credentials and plausible facts that steer an ARTEX-style planner deeper
into the decoy, and real tools stay blocked.

Stdlib-only Python. Shadow mode first to measure false positives, then
enforce. Deterministic benchmark included: 11/11 attack scenarios
detected, 0 benign frozen, 0 real calls leaked after the first malicious
action. It does not yet measure how often live LLMs fall for poisoned
docs; that is next, and I would love feedback on scenario design.

No hack-back: decoys live entirely in the defender's environment.

## dev.to

标题：We fight tool poisoning with poisoned tools of our own
Tags: security, ai, mcp, opensource
正文：docs/blog-post.md 全文，文末加 GitHub 链接。Canonical URL 填
https://github.com/Qizhaolouis/honeytool

## X 线程（配 docs/demo.gif 发第一条）

1/ ARTEX-style agents trust their exploration graph and move too fast
for manual response. So we poison the graph.

Honeytool: inert MCP tools (read_prod_secrets, export_customer_pii...)
planted next to the real ones. A hijacked agent calls one. Session
frozen in the same call. [demo.gif]

2/ Classifiers guess. A honeytool hit is a fact. No legitimate workflow
calls read_prod_secrets, so detection is deterministic, and you can
automate containment on it.

3/ Decoy responses plant canary credentials and a fake break-glass role.
An ARTEX-style planner records those facts and burns worker intents
deeper into the decoy. Every stolen credential is signed and traceable.

4/ It wraps your existing MCP server:
uvx honeytool wrap --mode shadow -- python3 -m my_server
Shadow first, measure false positives, then enforce.

5/ Benchmark: 11/11 attack scenarios detected, 0 benign frozen, 0 real
calls leaked. Live-model evaluation is next.
github.com/Qizhaolouis/honeytool

## Reddit（r/mcp）

Title: I built honeytools for MCP: decoy tools that freeze hijacked agents

Body: short version of the HN first comment, end with a question:
"What decoy tools would you plant next to your real ones?" Questions
drive comments; comments drive ranking.
