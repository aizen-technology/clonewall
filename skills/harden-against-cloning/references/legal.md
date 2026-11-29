# Legal and contractual levers

**Not legal advice.** Tell the user to confirm with counsel in each jurisdiction they operate in. AI-agent cloning
has no case law yet: the community list of REA reconstructions (checked to 26 Nov 2026) records rebuilt commercial
features but no vendor takedown, lawsuit or statement.

## The pattern across jurisdictions

A clean-room rebuild from observed behaviour defeats most copyright claims over code and most trade-secret claims,
because reverse engineering a product you lawfully obtained is generally lawful. Critics argue one agent doing both
the analysis and the rebuild is not a real clean room; that is an argument, not a ruling. What survives:

1. **Contract** against whoever accepted your terms (logged-in users, API keys, licensees).
2. **Trademark, trade dress and passing off** against confusing clones.
3. **Patents**, where you have them.
4. **Copied assets** (UI text, icons, images, docs, data) stay actionable when copied literally.
5. **EU database right** over substantial data, in the EU only.

So the practical posture is: enforceable logged-in terms, evidence-grade canaries and logs, and brand protection.

## India (home jurisdiction for Aizen)

- Copyright Act s.52(1)(ab) allows reverse engineering for interoperability, and s.52(1)(ac) observing, studying and
  testing. Unlike the EU, Indian law does not void contrary contract terms, and contractual reverse-engineering bans
  are reported to be broadly enforceable between the parties. A clickwrap EULA and logged-in terms with explicit
  anti-reverse-engineering, anti-scraping and anti-cloning clauses are worth more here than in Europe.
- No sui generis database right; compilations need a "modicum of creativity" (*Eastern Book Co. v. Modak*). No trade
  secrets statute: confidentiality rests on contract and breach of confidence.
- IT Act s.43 penalises extracting data without permission. The government told the Rajya Sabha (Feb 2025) that
  scraping may breach it; no court has applied it to scraping yet.
- Software "per se" is not patentable (Patents Act s.3(k)); passing off has a strong tradition.
- Electronic evidence needs a Bharatiya Sakshya Adhiniyam 2023 s.63 certificate. Build log and canary pipelines that
  can produce one: immutable, timestamped, hash-chained.

## United States

- CFAA is weak against logged-out copying after *Van Buren* (2021) and *hiQ v. LinkedIn* (9th Cir. 2022). A written
  revocation of access followed by circumvention is the strongest fact pattern (*Power Ventures*).
- Contract works against logged-in users (hiQ ultimately lost on its user agreement), but terms that cover only
  logged-in use do not reach logged-off scraping (*Meta v. Bright Data*, 2024), and contract claims over public data
  can be preempted by copyright (*X v. Bright Data*).
- Anti-reverse-engineering clauses have been enforced (*Bowers v. Baystate*); absent a contract, intermediate copying
  to reverse engineer is fair use (*Sega*, *Connectix*). *Google v. Oracle* weakens claims over reimplemented APIs.
- DMCA §512 takedowns work against literally copied code and assets; design patents on GUIs survive independent
  creation.

## European Union (if you serve EU users)

- Software Directive Art. 5(3) and Art. 6 allow observing, testing and decompiling for interoperability, and Art. 8
  makes contract terms to the contrary void. Art. 6 does bar using decompiled information to build a substantially
  similar program, the closest EU hook against a clone.
- The Trade Secrets Directive makes reverse engineering of a lawfully obtained product lawful.
- The database right protects substantial investment, but *CV-Online* (2021) requires harm to that investment.
  *Ryanair* lets contract restrict use of databases the Directive does not protect.
- DSM Directive Art. 4: a machine-readable text-and-data-mining reservation (robots.txt AI entries, TDMRep) is
  effective against AI-training scrapers.

## What to put in the report

- Whether terms of service and the EULA explicitly forbid reverse engineering, scraping, automated access and
  building competing products, and whether users accept them by clickwrap before reaching valuable data.
- Whether canary records and request logs are kept in a form that can be produced as evidence.
- Whether a licence notice ships in bundles and binaries (a marker of notice, see agents.md).
- Trademarks registered for the product name and logo.

These are the user's decisions, not code changes. State them as recommendations with "confirm with counsel".
