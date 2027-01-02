# Signal to noise board

How loud a named software vulnerability was, set against the public evidence that it was exploited.

**Comparison page:** https://grumby42.github.io/signal-to-noise-board/

**Action page:** https://grumby42.github.io/signal-to-noise-board/actions.html

Both pages are built from one template and one data pull, so they always carry the same build id.

## What it shows

- **Noise:** GitHub repositories, GitHub issues and Hacker News posts that name the CVE, by day since publication.
- **Signal:** four evidence rungs from public records. On CISA KEV; on KEV within 7 days; on KEV and rated automatable in CISA's SSVC decision; KEV marks known ransomware use.
- **Baseline:** every CVE published since 3 November 2021 that is on KEV or has at least 10 repositories naming it, so the headline figures do not rest on a hand-picked list.
- **Team guidance:** what analysts, responders, forensics and detection engineers each look for, do and reuse, with a source on every line. Names without researched guidance show a summary copied from public records.
- **What is being attacked:** the products CISA added to its exploited list most often in the last 12 months.
- **Open doors:** per vulnerability, the affected version ranges, components and workarounds from the CVE record, the settings and exposures the guidance sources name, and a link to a Nuclei template where one exists.

## Rules this project holds to

- Every figure comes from a public source fetched in that build. Nothing is estimated or carried forward.
- If a source cannot be fetched, the build stops and the last good page stays up.
- Every guidance line names the source it came from. Lines with one source are marked. Sources that could not be read are listed on the page.
- Each build carries a build id (`SNR-YYYYMMDD-HHMMZ`) and a UTC ship time.

## How it updates

`.github/workflows/refresh.yml` runs `pipeline/refresh.py` once a day, and again whenever a pipeline file changes. It rebuilds `index.html` and `actions.html` from:

| File | Purpose |
|---|---|
| `pipeline/events.json` | The named vulnerabilities being tracked |
| `pipeline/playbooks.json` | Team guidance and its sources |
| `pipeline/changelog.json` | Revision log shown on the page |
| `pipeline/template.html` | The page |
| `pipeline/data.json` | The last fetched data |

Run it by hand with `python3 pipeline/refresh.py`. Use `--rebuild` to rebuild the page from the last data without fetching.

## Sources

- [CISA Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data)
- [CVE Program records](https://github.com/CVEProject/cvelistV5), including CISA's SSVC decisions
- [FIRST EPSS](https://www.first.org/epss/)
- [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- GitHub issue search
- [Hacker News search](https://hn.algolia.com/api) (runs in GitHub Actions)
- [GDELT](https://www.gdeltproject.org/) news search, requested each build and shown only when it answers
- [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) and [Metasploit](https://github.com/rapid7/metasploit-framework) module metadata

## Known limits

The page lists its own limits under "How to read this, and where it is still weak". The main ones: news data is often unavailable because GDELT rate-limits shared build servers, there are no exposed-server counts yet, and the GitHub channels favour open-source software.
