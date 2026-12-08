# Model comparison

Effort: `medium`. Reports: 6. Scores are means across reports. Quality = 0.5×technique F1 + 0.25×LLM IOC F1 + 0.25×entity recall.

| Model | Quality | Tech P | Tech R | Tech F1 | Tech R (lenient) | LLM IOC F1 | Merged IOC R | Entity R | Invalid IDs | Latency (s) | Cost/report |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Claude Sonnet 5.5 | **97%** | 94% | 96% | 95% | 99% | 100% | 100% | 100% | 0 | 22.0 | $0.0592 |
| Claude Opus 5.5 | **96%** | 90% | 97% | 93% | 100% | 100% | 100% | 100% | 0 | 37.7 | $0.1757 |
| Claude Haiku 5.5 | **96%** | 95% | 91% | 93% | 97% | 100% | 100% | 98% | 0 | 47.9 | $0.0044 |

## Recommendation

- Highest quality: **claude-sonnet-5-5** (97%).
- Best value (within 3 points of the best quality, lowest cost): **claude-haiku-5-5** ($0.0044/report).

## Per-report detail

### claude-haiku-5-5 - 01_ransomware_nightvault.md
Tech P/R/F1 92%/94%/93%; LLM IOC F1 100%; entity R 88%; 10.96s; $0.0056
- Missed techniques: T1069.002
- Unexpected techniques: T1003.006, T1573.001
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-haiku-5-5 - 02_apt_phishing_coppermantis.md
Tech P/R/F1 89%/100%/94%; LLM IOC F1 100%; entity R 100%; 128.0s; $0.0047
- Missed techniques: none
- Unexpected techniques: T1001.003, T1036.007, T1114.001
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-haiku-5-5 - 03_cloud_intrusion_saltyfern.md
Tech P/R/F1 100%/73%/85%; LLM IOC F1 100%; entity R 100%; 6.21s; $0.0042
- Missed techniques: T1098.005, T1219, T1535, T1684.001
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-haiku-5-5 - 04_infostealer_lumapeek.txt
Tech P/R/F1 96%/94%/95%; LLM IOC F1 100%; entity R 100%; 92.53s; $0.0045
- Missed techniques: T1218.007
- Unexpected techniques: T1059.003
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-haiku-5-5 - 05_lolbins_quietheron.md
Tech P/R/F1 100%/93%/97%; LLM IOC F1 100%; entity R 100%; 24.58s; $0.0039
- Missed techniques: T1090
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-haiku-5-5 - 06_supply_chain_pyfang.md
Tech P/R/F1 94%/92%/93%; LLM IOC F1 100%; entity R 100%; 25.4s; $0.0038
- Missed techniques: T1071.001
- Unexpected techniques: T1008
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 01_ransomware_nightvault.md
Tech P/R/F1 100%/100%/100%; LLM IOC F1 100%; entity R 100%; 43.21s; $0.2280
- Missed techniques: none
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 02_apt_phishing_coppermantis.md
Tech P/R/F1 85%/100%/92%; LLM IOC F1 100%; entity R 100%; 40.56s; $0.2137
- Missed techniques: none
- Unexpected techniques: T1001.003, T1027.011, T1036.004, T1036.007, T1114.001
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 03_cloud_intrusion_saltyfern.md
Tech P/R/F1 90%/93%/92%; LLM IOC F1 100%; entity R 100%; 35.92s; $0.1963
- Missed techniques: T1219
- Unexpected techniques: T1033, T1583.003, T1665
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 04_infostealer_lumapeek.txt
Tech P/R/F1 78%/100%/88%; LLM IOC F1 100%; entity R 100%; 40.14s; $0.2095
- Missed techniques: none
- Unexpected techniques: T1008, T1027.013, T1057, T1059.003, T1560.002, T1564.012, T1583.001
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 05_lolbins_quietheron.md
Tech P/R/F1 96%/87%/91%; LLM IOC F1 100%; entity R 100%; 33.01s; $0.1053
- Missed techniques: T1036.003, T1090
- Unexpected techniques: T1036.005
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-opus-5-5 - 06_supply_chain_pyfang.md
Tech P/R/F1 91%/100%/95%; LLM IOC F1 100%; entity R 100%; 33.49s; $0.1012
- Missed techniques: none
- Unexpected techniques: T1008, T1036.004
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 01_ransomware_nightvault.md
Tech P/R/F1 100%/100%/100%; LLM IOC F1 100%; entity R 100%; 25.49s; $0.1021
- Missed techniques: none
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 02_apt_phishing_coppermantis.md
Tech P/R/F1 89%/100%/94%; LLM IOC F1 100%; entity R 100%; 24.64s; $0.0582
- Missed techniques: none
- Unexpected techniques: T1001.003, T1027.011, T1036.007
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 03_cloud_intrusion_saltyfern.md
Tech P/R/F1 100%/87%/93%; LLM IOC F1 100%; entity R 100%; 20.24s; $0.0478
- Missed techniques: T1098.005, T1219
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 04_infostealer_lumapeek.txt
Tech P/R/F1 81%/94%/87%; LLM IOC F1 100%; entity R 100%; 23.23s; $0.0547
- Missed techniques: T1685
- Unexpected techniques: T1008, T1059.003, T1560.002, T1564.012, T1608.005
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 05_lolbins_quietheron.md
Tech P/R/F1 100%/93%/97%; LLM IOC F1 100%; entity R 100%; 20.22s; $0.0479
- Missed techniques: T1090
- Unexpected techniques: none
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none

### claude-sonnet-5-5 - 06_supply_chain_pyfang.md
Tech P/R/F1 95%/100%/97%; LLM IOC F1 100%; entity R 100%; 18.28s; $0.0447
- Missed techniques: none
- Unexpected techniques: T1008
- Missed IOCs (LLM): none
- Extra IOCs (LLM): none
