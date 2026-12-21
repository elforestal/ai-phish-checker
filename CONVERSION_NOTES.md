# Conversion notes: n8n template → AI Phish Checker

Source: n8n Team workflow template #1992, ["Phishing analysis - URLScan.io and VirusTotal"](https://n8n.io/workflows/1992-phishing-analysis-urlscanio-and-virustotal/). Its exported file was read as reference data only and is not included in this repository.

AI Phish Checker replaces that inbox automation with a public web page. A visitor pastes a link or message and gets a risk level, the evidence, and next steps.

## Bugs found in the template

### Known bugs (fixed in the conversion)
| # | Bug in the template | What it caused | How AI Phish Checker handles it |
|---|---|---|---|
| 1 | The Slack message refers to `$('Microsoft Outlook')` and `$('urlscan.io')`. Neither node exists; the real names are "Get all unread messages" and "URLScan: Get report". | The Slack step fails or posts empty fields. | Slack removed. Results are shown on the page from data the app holds directly. |
| 2 | "No error?" tests `error isNotEmpty`, so its **true** branch (an error happened) goes straight to Merge Reports. No branch retries, including when the report isn't ready after the 60-second wait. | Failed scans are passed on as if they finished, and are never retried. | The urlscan.io tool polls with a time limit and reports a failure as a failure ("check incomplete"). |
| 3 | VirusTotal "Get report" runs straight after the submit, with no wait or polling, and sends a meaningless `resource` query parameter pointing at a docs URL. | Reports are usually still queued or empty. | VirusTotal removed (its free API bars commercial use). |
| 4 | Merge Reports pairs results **by position**. | When one branch fails or skips a link, reports get attached to the wrong link. | Every result is keyed by link ID (`L1`…`Ln`). Nothing is matched by position. |
| 5 | urlscan.io visibility is never set. | Scans use the account default, often **public**, which publishes the link. | Scans are always `private`, set in code. A test checks the request body. |
| 6 | The code step runs `print(text)` on every email body. | Full email contents end up in the execution log. | Logs contain allow-listed event fields only: no message text, URLs, domains or IPs. |

### Extra issues found during review
| # | Issue | Effect |
|---|---|---|
| 7 | Emails are marked read **before** analysis. | If the run fails, those emails are never analysed. |
| 8 | The code step reads the body from the "Mark as read" output. | That output may not include the body. |
| 9 | ioc-finder is installed at runtime with `micropip`, unpinned. | Supply-chain risk, and results that change between runs. Now pinned with hashes. |
| 10 | No limit on links per email or scans per run. | Quota and cost have no ceiling. Now capped. |
| 11 | The Slack channel is hard-coded to `test-giulio-public`. | Results go to a test channel named "public". |

## What was kept, changed and removed
See `docs/PLAN.md`, section 2. This file gets its final update in the documentation stage.
