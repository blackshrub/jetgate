# Standards and audits

Banks, hospitals, insurers and public offices have to show an auditor that their systems meet a standard. This page shows which of its
requirements a web server can meet, what jetgate does for each of them, and what is missing.

An auditor examines an organization and not a program. No web server can therefore be "ISO 27001 certified" or "HIPAA compliant" by itself.
It can do its part, and two words say how far that part goes:

| Word | Meaning |
| --- | --- |
| **Audit-ready** | jetgate has every [function](#functions) that the standard asks of a web server, each with a setting and a document. The rest of the standard concerns your organization. |
| **Partly** | At least one of these functions is missing. The column "Missing" names it. |

[Choose your country and your field](https://jetgate.io/compliance/) on the website, or use the tables below.

We read each standard in its official text or in a public law library, and the tables name the place, so that your auditor can check it. ISO
sells its standards and CIS asks for a registration, so for these two we compared the titles of the controls. This is our own assessment of
2 January 2027, for version 1.0.1. It is no certificate and no legal advice, and no independent body has confirmed it. jetgate holds no
certificate of its own, such as FIPS 140-3 or Common Criteria, and there has been [no independent audit](../README.md#project-status) to date.

## Functions

Standards all over the world ask much the same of a web server. These are the functions, and the tables below refer to them by name.

| Function | What jetgate does | State |
| --- | --- | --- |
| Encrypted connections | TLS 1.2 and 1.3, and nothing older. [Certificates renew themselves](certificates.md#automatic-renewal), and the key exchange is [safe from quantum computers](certificates.md#quantum-safe-encryption). [Connections to the application](applications.md#applications-behind-https) can be encrypted as well. `jetgate certificates` lists every certificate with its last day. | Included |
| Web application firewall | [Checks each request](firewall.md) and refuses attacks. It is active by default and [renews its rules itself](firewall.md#self-updating-protection). | Included |
| Access control | [Names and passwords](access.md#names-and-passwords), [sign-on through your identity provider](access.md#one-line-sign-on), [client certificates](certificates.md#client-certificates), and rules for [addresses](access.md#ip-address-rules) and [countries](access.md#countries), for a site or a single path | Included |
| Second factor | Your identity provider asks for it. jetgate [lets in only who has signed in there](access.md#one-line-sign-on). | With your provider |
| Limits | [Guessed passwords](access.md#brute-force-protection), [requests and connections](access.md#rate-limits) and [floods](access.md#flood-protection) are limited for each visitor. | Included |
| Access logs | [One line for each request](running.md#access-log) with the time, the address, the name of who has signed in, the request and the result, as text or JSON | Included |
| Monitoring | [Metrics for Prometheus](metrics.md) with [alerts](metrics.md#recommended-alerts), and [a message for each refused attack](firewall.md#log) | Included |
| Availability | [Health checks and retries](applications.md#self-healing-load-balancing), [upgrades without a lost request](running.md#zero-loss-upgrades), and [the way back to an earlier configuration](running.md#returning-to-an-earlier-configuration) | Included |
| Secure configuration | [Every change is checked](running.md#fail-safe-configuration) before it goes live. The threads that serve visitors have [no administrator rights](running.md#user-and-permissions), and [files with secrets stay closed](access.md#files-that-stay-closed). | Included |
| Security updates | [Signed packages](../SECURITY.md#keys-of-the-packages), public [advisories](https://github.com/blackshrub/jetgate/security/advisories), and [deadlines for corrections](../SECURITY.md#findings-of-our-own-checks) | Included |
| Software components | Each [release](https://github.com/blackshrub/jetgate/releases) has [a list of all its libraries](install.md#program-without-a-package) in the format CycloneDX, and a signed list of its files. | Included |
| Protected logs | jetgate writes files, which [Loki, Elasticsearch and similar programs](running.md#messages-as-json) can collect. It does not send them to another server itself, and it does not show whether somebody has changed a line. The packages keep logs for 14 days. `rotate 365` in `/etc/logrotate.d/jetgate` keeps them for a year. | Missing |
| Record of administrators | [`jetgate changes`](running.md#returning-to-an-earlier-configuration) shows who changed which file and when, for 90 days. Separate roles for administrators are missing: whoever can write the configuration can change everything. | Missing |
| Account rules | The end of a session after a time without activity, and the lock of an account in a [file of names and passwords](access.md#names-and-passwords) after wrong attempts. A session ends [after a fixed time](access.md#setup). With single sign-on, your identity provider can lock accounts. | Missing |
| Masked personal data | [The log of the firewall](firewall.md#audit-log) hides passwords, tokens and cookies. The access log can leave out the address of a visitor, but it cannot shorten it. | Missing |
| Payment page scripts | A list of the scripts on a payment page, and an alert when one of them changes | Missing |
| Validated encryption | The library for encryption exists with a FIPS 140-3 certificate. jetgate is not built with it yet. | Missing |

Version 2.0.0 will bring the missing functions. It is released when every function of this table is included.

This configuration has the lines that an auditor asks for most often. It admits employees to `/admin/` by name, limits wrong passwords,
and keeps both logs:

```jetgate
log-format audit '\{"time":"{time.iso}","client":"{client}","user":"{user}","host":"{host}","request":"{method} {path}","status":{status},"tls":"{tls}","cipher":"{tls.cipher}"}'

shop.example.com {
  app 127.0.0.1:3000
  tls 1.2 1.3
  header Strict-Transport-Security "max-age=31536000"
  rules on
  rules log /var/log/jetgate/firewall.log
  log /var/log/jetgate/shop.json audit

  /admin/* {
    login /etc/jetgate/users "Staff only"
    limit 5/m per client for 401
  }
}
```

## Standards used everywhere

| Standard | For | State | Included | Missing |
| --- | --- | --- | --- | --- |
| [PCI DSS 4.0.1](https://www.pcisecuritystandards.org/document_library/)<br>[17 requirements](#pci-dss-in-detail) | Payment cards | Partly | Encrypted connections, web application firewall, second factor, access logs, security updates, software components | Protected logs, record of administrators, account rules, payment page scripts |
| [ISO/IEC 27001:2022](https://www.iso.org/standard/27001)<br>[Annex A, 14 controls](#isoiec-27001-in-detail) | Every organization | Partly | Encrypted connections, web application firewall, access control, limits, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, masked personal data |
| [NIST CSF 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf)<br>[15 requirements](#requirements-by-number) | Every organization | Audit-ready | Encrypted connections, access control, access logs, monitoring, availability, secure configuration, security updates, software components |  |
| [CIS Controls v8.1](https://www.cisecurity.org/controls/cis-controls-list)<br>[14 requirements](#requirements-by-number) | Every organization | Partly | Encrypted connections, web application firewall, access control, second factor, access logs, monitoring, secure configuration, security updates, software components | Protected logs |
| [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release)<br>[17 requirements](#requirements-by-number) | Every organization | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, secure configuration, security updates, software components | Protected logs, account rules, masked personal data |
| [CSA CCM v4.1](https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1)<br>[14 requirements](#requirements-by-number) | Every organization | Partly | Encrypted connections, web application firewall, access control, second factor, access logs, monitoring, secure configuration, security updates | Protected logs, masked personal data, validated encryption |

## Standards by country

The standards of the table above apply in these countries as well.

### Europe

| Standard | Country | For | State | Included | Missing |
| --- | --- | --- | --- | --- | --- |
| [DORA](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32024R1774)<br>Art. 9, 10; 2024/1774: Art. 6, 10, 11, 12, 13, 21 | European Union | Banks | Partly | Encrypted connections, web application firewall, access control, second factor, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, account rules |
| [NIS2](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32024R2690)<br>[15 requirements](#requirements-by-number) | European Union | Critical services | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, account rules |
| [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj)<br>Art. 32(1) | European Union, Iceland, Liechtenstein, Norway | Personal data | Partly | Encrypted connections, access control, availability | Masked personal data |
| [SecNumCloud](https://cyber.gouv.fr/sites/default/files/document/secnumcloud-referentiel-exigences-v3.2.pdf)<br>[12 requirements](#requirements-by-number) | France | Government | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates | Protected logs, record of administrators, account rules |
| [BSI C5](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/CloudComputing/ComplianceControlsCatalogue/2026/C5_2026.pdf?__blob=publicationFile)<br>[12 requirements](#requirements-by-number) | Germany | Government | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, account rules |
| [BSI IT-Grundschutz](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/06_APP_Anwendungen/APP_3_2_Webserver_Edition_2023.pdf?__blob=publicationFile)<br>APP.3.2.A1, A2, A4, A5, A11, A15, A18 | Germany | Government | Audit-ready | Encrypted connections, access control, limits, access logs, monitoring, availability, secure configuration |  |
| [ENS](https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191)<br>[9 requirements](#requirements-by-number) | Spain | Government | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, account rules, validated encryption |
| [FINMA 2023/1](https://www.finma.ch/en/~/media/finma/dokumente/dokumentencenter/myfinma/rundschreiben/finma-rs-2023-01-20221207.pdf)<br>Margin nos. 61-70 | Switzerland | Banks | Audit-ready | Web application firewall, access logs, monitoring, availability |  |
| [FADP (revDSG)](https://www.fedlex.admin.ch/eli/cc/2022/491/en)<br>FADP Article 8; DPO Articles 3 and 4 | Switzerland | Personal data | Partly | Encrypted connections, access control, access logs, monitoring, availability, security updates | Protected logs |
| [KVKK](https://www.mevzuat.gov.tr/mevzuatmetin/1.5.6698.pdf)<br>Article 12(1) | Türkiye | Personal data | Audit-ready | Encrypted connections, access control |  |
| [NCSC CAF](https://www.ncsc.gov.uk/files/NCSC-Cyber-Assessment-Framework-4.0.pdf)<br>A4.b, B2.a, B2.c, B3.b, B4.b, B4.d, B5.b, C1.a, C1.b | United Kingdom | Critical services | Partly | Encrypted connections, access control, second factor, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators |
| [Cyber Essentials](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)<br>Controls 1 to 4 | United Kingdom | Every company | Partly | Access control, second factor, limits, secure configuration, security updates | Record of administrators, account rules |

### Americas

| Standard | Country | For | State | Included | Missing |
| --- | --- | --- | --- | --- | --- |
| [Ley 25.326](https://www.argentina.gob.ar/normativa/nacional/ley-25326-64790/actualizacion)<br>Article 9(1) | Argentina | Personal data | Audit-ready | Encrypted connections, access control, monitoring, availability |  |
| [CMN 4.893 and BCB 85](https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893)<br>Art. 3, II; § 2, I to XII; § 9, III in both | Brazil | Banks | Audit-ready | Encrypted connections, web application firewall, access control, second factor, access logs, monitoring, availability, secure configuration, security updates |  |
| [LGPD](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)<br>Article 46 | Brazil | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [OSFI B-13](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/technology-cyber-risk-management)<br>2.6.1, 3.2.2, 3.2.3, 3.2.4, 3.2.6, 3.2.7, 3.2.8, 3.3.1, 3.3.2 | Canada | Banks | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, secure configuration, security updates | Protected logs |
| [PIPEDA](https://laws-lois.justice.gc.ca/eng/acts/P-8.6/)<br>Schedule 1, 4.7.1 and 4.7.3 | Canada | Personal data | Audit-ready | Encrypted connections, access control |  |
| [Ley 21.719](https://www.bcn.cl/leychile/navegar?idNorma=1209272)<br>Article 14 quinquies. Applies from 15 October 2027 | Chile | Personal data | Partly | Encrypted connections, access control, availability | Masked personal data |
| [Ley 1581](http://www.secretariasenado.gov.co/senado/basedoc/ley_1581_2012.html)<br>Article 4(g) | Colombia | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [NYDFS 23 NYCRR 500](https://www.law.cornell.edu/regulations/new-york/23-NYCRR-500.14)<br>[8 requirements](#requirements-by-number) | United States | Banks | Partly | Encrypted connections, web application firewall, access control, second factor, access logs, monitoring, security updates | Protected logs, record of administrators |
| [GLBA Safeguards Rule](https://www.law.cornell.edu/cfr/text/16/314.4)<br>[7 requirements](#requirements-by-number) | United States | Finance | Audit-ready | Encrypted connections, access control, second factor, access logs, monitoring, secure configuration, security updates |  |
| [CMMC 2.0 Level 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r2.pdf)<br>[18 requirements](#requirements-by-number) | United States | Government | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, secure configuration, security updates | Protected logs, record of administrators, account rules, validated encryption |
| [NIST SP 800-53 r5 (FedRAMP)](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5)<br>[23 requirements](#requirements-by-number) | United States | Government | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates, software components | Protected logs, record of administrators, account rules, validated encryption |
| [HIPAA Security Rule](https://www.law.cornell.edu/cfr/text/45/164.312)<br>[45 CFR § 164.312](#hipaa-in-detail) | United States | Health | Partly | Encrypted connections, access control, access logs | Account rules |
| [21 CFR Part 11](https://www.law.cornell.edu/cfr/text/21/11.10)<br>11.10(d), 11.10(e), 11.10(g), 11.30, 11.300(a), 11.300(d) | United States | Medicines and medical devices | Partly | Encrypted connections, access control, access logs, monitoring | Protected logs |
| [CCPA (California)](https://cppa.ca.gov/regulations/pdf/ccpa_statute.pdf)<br>Civil Code 1798.100(e), 1798.150(a)(1) and 1798.81.5(b) | United States | Personal data | Audit-ready | Encrypted connections, access control |  |
| [New York SHIELD Act](https://newyork.public.law/laws/n.y._general_business_law_section_899-bb)<br>General Business Law § 899-bb(2)(b)(ii) | United States | Personal data | Audit-ready | Encrypted connections, web application firewall, access control, monitoring, availability |  |

### Asia and Pacific

| Standard | Country | For | State | Included | Missing |
| --- | --- | --- | --- | --- | --- |
| [Privacy Act 1988](https://www.legislation.gov.au/C2004A03712/latest/text)<br>Australian Privacy Principle 11.1 | Australia | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [Cybersecurity Law (CSL)](https://www.cac.gov.cn/2025-12/29/c_1768735112911946.htm)<br>Article 23(2) to (4) | China | Every company | Partly | Encrypted connections, web application firewall, access control, access logs, monitoring, availability | Protected logs |
| [PIPL](http://www.npc.gov.cn/npc/c2/c30834/202108/t20210820_313088.html)<br>Article 51(3) and (4) | China | Personal data | Partly | Encrypted connections, access control | Masked personal data |
| [HKMA TM-E-1](https://brdr.hkma.gov.hk/eng/doc-ldg/docId/getPdf/20241101-3-EN/TM-E-1.pdf)<br>[10 requirements](#requirements-by-number) | Hong Kong | Banks | Audit-ready | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, security updates |  |
| [PDPO](https://www.elegislation.gov.hk/hk/cap486)<br>Schedule 1, Principle 4(1) | Hong Kong | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [CERT-In Directions](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf)<br>Direction (iv) | India | Every company | Partly | Access logs | Protected logs |
| [DPDP Act and Rules](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)<br>[3 requirements](#requirements-by-number) | India | Personal data | Partly | Encrypted connections, access control, access logs, monitoring, availability | Protected logs, masked personal data |
| [POJK 11/2022 and SEOJK 29/2022 (OJK)](https://ojk.go.id/id/regulasi/Pages/Ketahanan-dan-Keamanan-Siber-Bagi-Bank-Umum.aspx)<br>POJK Art. 17, 21, 54; SEOJK Annex I 2.g, 2.j, 3.b, 4.1.b | Indonesia | Banks | Partly | Encrypted connections, web application firewall, second factor, access logs, monitoring, availability, security updates | Protected logs |
| [Permenkes 24/2022](https://peraturan.bpk.go.id/Details/245544/permenkes-no-24-tahun-2022)<br>Pasal 20 (4)-(5), 29, 30 (1)-(3) | Indonesia | Health | Audit-ready | Access control, availability |  |
| [UU PDP (Law 27/2022)](https://peraturan.go.id/id/uu-no-27-tahun-2022)<br>Art. 31, 35, 36, 39 | Indonesia | Personal data | Audit-ready | Encrypted connections, access control, access logs |  |
| [APPI](https://www.ppc.go.jp/personalinfo/legal/guidelines_tsusoku/)<br>Article 23; guidelines of the PPC, 10-6 | Japan | Personal data | Audit-ready | Encrypted connections, web application firewall, access control, access logs, monitoring, availability, security updates |  |
| [BNM RMiT](https://www.bnm.gov.my/documents/20124/938039/pd-rmit-sep26.pdf)<br>[10 requirements](#requirements-by-number) | Malaysia | Banks | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, security updates | Protected logs |
| [PDPA (Malaysia)](https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BM.pdf)<br>Section 9(1) | Malaysia | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [Privacy Act 2020](https://www.privacy.org.nz/privacy-act-2020/privacy-principles/5/)<br>Principle 5 | New Zealand | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [Data Privacy Act (RA 10173)](https://lawphil.net/statutes/repacts/ra2012/ra_10173_2012.html)<br>Section 20(a) to (c); implementing rules, Section 28 | Philippines | Personal data | Audit-ready | Encrypted connections, web application firewall, access control, monitoring, availability, security updates |  |
| [MAS TRM](https://www.mas.gov.sg/-/media/mas/regulations-and-financial-stability/regulatory-and-supervisory-framework/risk-management/trm-guidelines-18-january-2021.pdf)<br>[11 requirements](#requirements-by-number) | Singapore | Banks | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, availability, secure configuration, security updates | Protected logs, record of administrators |
| [PDPA (Singapore)](https://sso.agc.gov.sg/Act/PDPA2012?ProvIds=P16-#pr24-)<br>Section 24 | Singapore | Personal data | Audit-ready | Encrypted connections, access control |  |
| [PIPA](https://www.law.go.kr/행정규칙/개인정보의안전성확보조치기준)<br>Article 29; safety standard, Articles 5 to 8 | South Korea | Personal data | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring | Protected logs |
| [PDPA (Taiwan)](https://law.moj.gov.tw/LawClass/LawOldVer.aspx?pcode=I0050021&lnndate=20230531&lser=001)<br>Article 27; enforcement rules, Article 12(2) | Taiwan | Personal data | Audit-ready | Encrypted connections, access control, access logs, availability |  |
| [PDPA (Thailand)](https://www.mdes.go.th/uploads/tinymce/source/%E0%B8%AA%E0%B8%84%E0%B8%AA/Personal%20Data%20Protection%20Act%202019.pdf)<br>Section 37(1); notification on security measures, Clause 4 | Thailand | Personal data | Audit-ready | Encrypted connections, access control, access logs, monitoring, availability |  |
| [PDPL (Law 91/2025)](https://datafiles.chinhphu.vn/cpp/files/vbpq/2025/7/91qh.signed.pdf)<br>Article 37(1)(c) | Vietnam | Personal data | Audit-ready | Encrypted connections, access control |  |

### Middle East and Africa

| Standard | Country | For | State | Included | Missing |
| --- | --- | --- | --- | --- | --- |
| [Data Protection Act (Act 843)](https://dataprotection.org.gh/data-protection-act-2012-act-843/)<br>Section 28 | Ghana | Personal data | Audit-ready | Encrypted connections, access control, availability |  |
| [Data Security Regulations 2017](https://www.gov.il/BlobFolder/legalinfo/data_security_regulation/en/5777%E2%80%932017.pdf)<br>Regulations 9, 10, 13, 14, 17 and 18 | Israel | Personal data | Partly | Encrypted connections, web application firewall, access control, limits, access logs, monitoring, availability, security updates | Protected logs |
| [Data Protection Act 2019](https://www.odpc.go.ke/wp-content/uploads/2024/02/TheDataProtectionAct__No24of2019.pdf)<br>Sections 41(4) and 42(1) | Kenya | Personal data | Partly | Encrypted connections, availability | Masked personal data |
| [NDPA 2023](https://ndpc.gov.ng/wp-content/uploads/2024/03/Nigeria_Data_Protection_Act_2023.pdf)<br>Section 39 | Nigeria | Personal data | Partly | Encrypted connections, access control, availability | Masked personal data |
| [NCA ECC-2](https://cdn.nca.gov.sa/api/files/public/upload/86e09090-44e4-481f-bc28-355673607654_ECC--2024-EN.pdf)<br>2-2-3, 2-5-3, 2-8-3, 2-10-3, 2-12-3, 2-15-3 | Saudi Arabia | Critical services | Partly | Encrypted connections, web application firewall, access control, second factor, limits, access logs, monitoring, security updates | Protected logs |
| [PDPL (Saudi Arabia)](https://misa.gov.sa/app/uploads/2025/08/PersonalDataProtectionLaw.pdf)<br>Article 19 | Saudi Arabia | Personal data | Audit-ready | Encrypted connections, access control |  |
| [POPIA](https://www.justice.gov.za/legislation/acts/2013-004.pdf)<br>Section 19 | South Africa | Personal data | Audit-ready | Encrypted connections, access control, availability |  |

### Requirements by number

| Name | Requirements that concern a web server |
| --- | --- |
| NIST CSF 2.0 | PR.AA-03, PR.AA-05, PR.DS-02, PR.DS-11, PR.PS-01, PR.PS-02, PR.PS-04, PR.IR-01, PR.IR-03, PR.IR-04, DE.CM-01, DE.CM-09, ID.AM-02, ID.RA-01, GV.SC-07 |
| CIS Controls v8.1 | 2.1, 3.10, 4.1, 6.3, 6.5, 7.4, 8.2, 8.5, 8.9, 8.10, 13.3, 13.8, 13.10, 16.4 |
| OWASP ASVS 5.0 | V2.4.1, V3.4.1, V4.2.1, V6.3.1, V6.3.3, V7.3.1, V8.2.1, V12.1.1, V12.2.1, V13.4.1 to V13.4.7, V15.1.2, V15.2.1, V16.2.1, V16.2.5, V16.3.1, V16.4.2, V16.4.3 |
| CSA CCM v4.1 | CEK-03, DSP-10, IAM-05, IAM-13, I&S-03, I&S-09, LOG-02, LOG-03, LOG-04, LOG-08, LOG-09, TVM-03, TVM-06, CCC-06 |
| NIS2 | Art. 21(2); Annex 3.2, 4.1, 4.2, 5.1, 6.1, 6.3, 6.6, 6.7, 6.10, 9, 11.2, 11.3, 11.6, 11.7 |
| SecNumCloud | 9.5, 9.6, 10.2, 12.2, 12.6, 12.7, 12.9, 12.11, 12.12, 13.2, 13.3, 17.2 |
| BSI C5 | 2026: OPS-10 to 18, 26 to 28, IAM-01, 03, 06, 08, CRY-04, COS-01, DEV-08, 13, BCM-03, PSS-06. Required from 1 June 2027 |
| ENS | Anexo II: op.acc.1-6, op.exp.2-4, 8, op.cont.2, op.mon.1, op.ext.3, mp.com.2-3, mp.s.2, 4 |
| NYDFS 23 NYCRR 500 | 500.5, 500.6, 500.7, 500.12, 500.14(a)(1), 500.14(a)(2), 500.14(b), 500.15 |
| GLBA Safeguards Rule | 16 CFR 314.4(c)(1), (c)(3), (c)(5), (c)(7), (c)(8), (d)(1), (d)(2) |
| CMMC 2.0 Level 2 | 3.1.1, 3.1.7, 3.1.8, 3.1.11, 3.3.1, 3.3.2, 3.3.5, 3.3.8, 3.3.9, 3.4.2, 3.5.3, 3.11.2, 3.13.1, 3.13.8, 3.13.11, 3.13.15, 3.14.1, 3.14.6 |
| NIST SP 800-53 r5 (FedRAMP) | AC-2, AC-3, AC-6(9), AC-7, AC-12, AU-2, AU-3, AU-9, AU-11, CM-6, CM-8, CP-10, IA-2(1), IA-2(2), RA-5, SC-5, SC-7, SC-8, SC-8(1), SC-13, SI-2, SI-4, SR-3 |
| HKMA TM-E-1 | 4.1.1, 4.1.4, 5.1.1, 5.2.1, 5.3.1, 5.3.3, 5.4.1, 5.4.2, 9.4.1, 9.5.3 |
| DPDP Act and Rules | Act, Section 8(5); Rule 6(1)(a) to (e). Applies from 13 May 2027 |
| BNM RMiT | 10.18, 10.20, 10.42, 10.53, 10.55, 10.57, App. 3 (1, 2), App. 5 (6), App. 12 (14.3.2) |
| MAS TRM | 7.4.1, 8.1.2, 9.1.3, 9.1.5, 11.2.1, 11.2.3, 11.2.7, 11.3.1, 12.2.2, 14.1.2, 14.1.3 |

## PCI DSS in detail

Version 4.0.1, for everybody who accepts payment cards.

| Requirement | Function | State | Your part |
| --- | --- | --- | --- |
| 2.2.7 Administrative access is encrypted | Encrypted connections | Met | jetgate has no console on the network. You administer it on the machine, for example over SSH. |
| 4.2.1 Strong encryption of card data on public networks | Encrypted connections | Met | |
| 4.2.1.1 List of keys and certificates | Encrypted connections | Met | Name who is responsible for each key |
| 6.3.2 List of software components | Software components | Met | The same list for your application |
| 6.3.3 Security updates are installed | Security updates | Met | Install critical ones within one month |
| 6.4.2 A firewall for web applications that prevents attacks | Web application firewall | Met | Look at what it reports |
| 6.4.3 Scripts on payment pages are known and permitted | Payment page scripts | Open | |
| 8.3.4 An account is locked after at most ten wrong passwords | Account rules | Open | Your identity provider may do this |
| 8.4.1 Second factor for administrators | Second factor | Yours | Switch it on at your identity provider |
| 10.2.1.1, 10.2.1.4 Each access and each refused attempt is logged | Access logs | Met | |
| 10.2.1.2 Everything that administrators do is logged | Record of administrators | Open | |
| 10.2.2 The log names person, event, time, result, origin and resource | Access logs | Met | |
| 10.3.2, 10.3.4 Logs are protected, and a change is noticed | Protected logs | Open | |
| 10.3.3 Logs are copied to a central server | Protected logs | Open | A program that collects the files |
| 10.5.1 Logs are kept for 12 months | Protected logs | Yours | `rotate 365` in `/etc/logrotate.d/jetgate` |
| 11.6.1 Changes to payment pages are noticed | Payment page scripts | Open | |
| 12.3.3 List of protocols and ciphers in use | Encrypted connections | Met | Review it once a year. `{tls}` and `{tls.cipher}` in the log show what visitors use. |

## HIPAA in detail

The technical safeguards of the Security Rule, 45 CFR § 164.312, for everybody in the United States who works with health records.

| Requirement | Function | State | Your part |
| --- | --- | --- | --- |
| (a)(1) Only persons with permission have access | Access control | Met | Decide who has it |
| (a)(2)(i) Each person has a name of their own | Access control | Met | One account for each person |
| (a)(2)(ii) Access in an emergency | Access control | Yours | A plan for it |
| (a)(2)(iii) Sign-out after a time without activity | Account rules | Open | Your application or your identity provider may do this |
| (a)(2)(iv) Stored records are encrypted | Encrypted connections | Yours | Encrypted disks and databases |
| (b) Access is recorded | Access logs | Met | Examine the logs |
| (c)(1) Records are not altered or destroyed improperly | Secure configuration | Yours | Your application |
| (d) A person is who they claim to be | Access control | Met | |
| (e)(1), (e)(2) Records are protected on the network | Encrypted connections | Met | |

## ISO/IEC 27001 in detail

Edition 2022, Annex A, for organizations of every kind. The text is sold by ISO, so this table has only the numbers and the titles of the controls.

| Control | Function | State | Your part |
| --- | --- | --- | --- |
| 5.15 Access control | Access control | Met | Decide who may enter what |
| 5.21 Managing information security in the ICT supply chain | Software components | Met | |
| 8.2 Privileged access rights | Record of administrators | Open | |
| 8.5 Secure authentication | Access control | Met | Second factor at your identity provider |
| 8.8 Management of technical vulnerabilities | Security updates | Met | Install the updates |
| 8.9 Configuration management | Secure configuration | Met | |
| 8.11 Data masking | Masked personal data | Open | |
| 8.14 Redundancy of information processing facilities | Availability | Met | A second server |
| 8.15 Logging | Protected logs | Open | |
| 8.16 Monitoring activities | Monitoring | Met | Somebody who receives the alerts |
| 8.21 Security of network services | Limits | Met | |
| 8.24 Use of cryptography | Encrypted connections | Met | Your own rules for encryption |
| 8.26 Application security requirements | Web application firewall | Met | The security of your application |
| 8.32 Change management | Secure configuration | Met | Who approves a change |

## How jetgate itself is developed

The [OSPS Baseline](https://baseline.openssf.org/versions/2026-08-28) of the Open Source Security Foundation has 64 requirements for open source projects,
in three levels. On 2 January 2027, the project meets 50 of them, 11 are open, and 3 do not apply.

| Open | What is missing | Planned for |
| --- | --- | --- |
| AC-03.01 | A change reaches `main` only with passed tests. The rule that it also has to come through a pull request is missing. | 2.0.0 |
| LE-02.01, QA-05.02 | The trained model of the new firewall engine has a license of its own, and nobody can read its numbers like source code. It moves to a package of its own. Version 1.0.1 does not contain it. | 2.0.0 |
| BR-06.01, DO-03.01 | The signed list of a release does not contain the container image. | 2.0.0 |
| BR-01.01, BR-01.03, BR-01.04, AC-04.01, AC-04.02 | The rights and the separation of our test server have not been documented. [A person reads each change from outside](../GOVERNANCE.md#tests-and-contributions-from-outside) before anything runs. | 2.0.0 |
| QA-07.01 | A second person approves each change. jetgate has one maintainer, and [the role of the reviewer is open](../GOVERNANCE.md#roles). | No date |

| Met | Where to check it |
| --- | --- |
| AC-01.01, AC-02.01, AC-03.02, BR-07.02, GV-01.01, GV-01.02, GV-04.01 | [Governance](../GOVERNANCE.md): roles, access and secrets |
| BR-02.01, BR-02.02, BR-04.01, LE-02.02, LE-03.02, QA-02.02 | [Releases](https://github.com/blackshrub/jetgate/releases) |
| BR-03.01, BR-03.02, BR-07.01, GV-02.01, LE-03.01, QA-01.01, QA-01.02, QA-02.01, QA-05.01 | [Repository](https://github.com/blackshrub/jetgate) |
| BR-05.01, DO-06.01, DO-07.01, GV-03.01, GV-03.02, LE-01.01, QA-03.01, QA-06.01, QA-06.02, QA-06.03 | [Contributing](../CONTRIBUTING.md): build, tests, dependencies and terms |
| DO-01.01, DO-02.01, DO-04.01, SA-02.01 | [Documentation](https://jetgate.io/docs/) and [versions](compatibility.md) |
| SA-01.01, SA-03.01, SA-03.02 | [Architecture and threat model](architecture.md) |
| DO-03.02, DO-05.01, VM-01.01, VM-02.01, VM-03.01, VM-04.01, VM-05.01, VM-05.02, VM-06.01 | [Security policy](../SECURITY.md) |
| VM-05.03, VM-06.02 | [Checks of the source code](security-testing.md#source-code) |

QA-04.01, QA-04.02 and VM-04.02 do not apply: the project has one repository, and no known vulnerability of a library concerns it.

## Your standard is missing

A standard appears here once we have compared its text with jetgate. SOC 2 is not in the tables yet, because the AICPA publishes its
criteria only for registered readers.

Tell us in the [discussions](https://github.com/blackshrub/jetgate/discussions) which one your auditor asks about, or write to
[partners@jetgate.io](mailto:partners@jetgate.io). Please use the same way if you are an auditor and disagree with a row.
