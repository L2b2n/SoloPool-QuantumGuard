# SQG-256 – Phase 1: Recherche & Machbarkeitsanalyse

Status: **experimentell, nicht begutachtet.** Keine Mainnet-Nutzung, kein echtes Geld.
Alle Zahlen in diesem Dokument sind **analytisch berechnet** (Skript `paramcalc.py`), keine Benchmarks.
Gemessene Leistungsdaten folgen erst in Phase 4.

---

> **Nachtrag Phase 2:** Der Kandidat mit w=64 (3.728 B) ist mit FIPS-205-`base_2b` nicht direkt umsetzbar (128 Bit nicht durch 6 teilbar). Finales L1: w=16, h=22, d=2, a=14, k=10 → **3.888 B**, Verify **685** Hash-Aufrufe (gemessen). Siehe `specifications/SQG-256-SPEC.md` §2.1.

## 1. Kernergebnis in drei Sätzen

1. Ein grundlegend neues hashbasiertes Signaturprinzip, das bekannte Größen-/Geschwindigkeitsgrenzen schlägt, ist **nicht begründbar** – die Grenzen sind informationstheoretisch, nicht mangelnde Kreativität.
2. Begründbar ist dagegen eine **Bitcoin-spezifische Architektur** aus bewiesenen Bausteinen (WOTS+, FORS, Hypertree, SHA-256), deren Mehrwert aus einer **begrenzten Signaturanzahl pro Schlüssel** kommt.
3. Bester Kandidat (`SQG-256-L1`): **3.728 Byte Signatur, 32 Byte Public Key**, Verifizierungsaufwand ≈ SLH-DSA-128s – also **~53 % kleiner bei gleicher Prüfgeschwindigkeit**, stateless und damit backup-sicher.

## 2. Bewertung der Referenzverfahren

| Verfahren | Zustand | Signatur (128-bit-Klasse) | Problem für Bitcoin |
|---|---|---|---|
| Lamport | Einmal | ~8 KB (n=16) bzw. 16 KB | Nur 1 Signatur pro Schlüssel, riesig |
| Winternitz (WOTS+) | Einmal | ~0,5–2 KB | Nur 1 Signatur; Wiederverwendung = Totalverlust |
| XMSS / LMS (SP 800-208) | **zustandsbehaftet** | ~2,5 KB | Zustandsverlust (Backup-Restore) ⇒ Schlüsselwiederverwendung ⇒ Fälschbarkeit |
| SPHINCS+ / SLH-DSA (FIPS 205) | stateless | 7.856 B (128s) / 17.088 B (128f) | Ausgelegt auf 2⁶⁴ Signaturen – für Bitcoin überdimensioniert |
| SHRINCS (auf bitcoindev zitiert) | zustandsbehaftet | ≈ 324 B (laut Thread) | Viel kleiner, aber Zustandsverwaltung nötig |
| Kudinov & Nick, ePrint 2025/2203 | stateless (SPHINCS+-Varianten) | ≈ 3.128 B bei 2²⁰ (optimiert) | **Direkte Vorarbeit:** gleiche Grundidee (reduzierte Signaturanzahl), ca. 20 % kleiner als SQG-L1 durch Änderungen an den Algorithmen. *(Nachtrag nach Phase 7)* |
| ML-DSA (FIPS 204) | stateless | 2.420 B | Gitterbasiert, nicht SHA-256-basiert; als Hybrid-/Vergleichsoption |

**Folgerung:** Stateful-Verfahren widersprechen der Anforderung „sichere Wiederherstellung aus Wallet-Backups“. SQG-256 wird **stateless** konzipiert.

## 3. Die eigentliche Idee von SQG-256

SLH-DSA garantiert Sicherheit für bis zu **q_s = 2⁶⁴** Signaturen pro Schlüssel. Ein Bitcoin-Schlüssel signiert realistisch nur eine Handvoll bis einige Tausend Transaktionen. Begrenzt man q_s (z. B. auf 2²⁰ ≈ 1 Mio.), kann der Hypertree flacher und der FORS-Teil kleiner werden.

**Was neu ist:** Parameterwahl und Profil für Bitcoin (q_s-Limit, w=64, Verifikationsbudget, Bitcoin-Domain-Separation, Witness-Format).
**Was bekannt ist:** WOTS+, FORS, Hypertree-Konstruktion, SHA-256, Tweakable-Hash-Modell aus SPHINCS+/FIPS 205. Die Idee reduzierter q_s ist in der Literatur bereits diskutiert – SQG-256 beansprucht keine Erfindung dieser Idee, sondern eine konkrete, geprüfte Ausprägung.

### Wichtig: Graceful Degradation statt Totalverlust
Wird das Limit überschritten (z. B. durch Wallet-Restore mit verlorenem Zähler), sinkt die Sicherheit **schrittweise**, nicht schlagartig:

| Signaturen pro Schlüssel | L1 Sicherheit (Forgery-Schranke) |
|---|---|
| 2²⁰ | 128,3 bit |
| 2²² | 123,0 bit |
| 2²⁴ | 116,0 bit |
| 2³⁰ | 79,4 bit |
| 2³⁴ | 48,1 bit ⚠ |

Wallets müssen trotzdem zählen und bei z. B. 2¹⁸ Signaturen eine Schlüsselrotation erzwingen.

## 4. Validierung des Rechenmodells

Das Skript reproduziert die Signaturgrößen aus FIPS 205 **exakt** und die veröffentlichten SPHINCS+-Sicherheitsniveaus:

| Satz | Größe berechnet | FIPS 205 | Forgery-Schranke @2⁶⁴ |
|---|---|---|---|
| SLH-DSA-128s | 7.856 | 7.856 ✓ | 133,7 bit |
| SLH-DSA-128f | 17.088 | 17.088 ✓ | 131,4 bit |
| SLH-DSA-192s | 16.224 | 16.224 ✓ | 193,9 bit |
| SLH-DSA-256s | 29.792 | 29.792 ✓ | 256,0 bit |

Hinweis: Ein früherer Lauf lieferte zu hohe Werte durch Gleitkomma-Auslöschung bei `lgamma(2^64)`; behoben durch inkrementelle Binomialberechnung.

## 5. Kandidaten-Parametersätze

Budget: ≤ 3 Mio. Hash-Aufrufe zum Signieren, ≤ 3.000 zum Verifizieren (≈ SLH-DSA-128s).

| Name | n | q_s | h | d | a | k | w | Signatur | PK | Verify-Hashes | Sign-Hashes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **SQG-256-L1** | 16 | 2²⁰ | 24 | 3 | 16 | 8 | 64 | **3.728 B** | 32 B | ~2.430 | ~2,75 Mio. |
| SQG-256-L1-30 | 16 | 2³⁰ | 27 | 3 | 13 | 14 | 64 | 4.736 B | 32 B | ~2.500 | ~2,71 Mio. |
| **SQG-256-L5** | 32 | 2²⁰ | 20 | 2 | 13 | 25 | 16 | **16.160 B** | 64 B | ~1.380 | ~2,81 Mio. |
| *Ref. SLH-DSA-128s* | 16 | 2⁶⁴ | 63 | 7 | 12 | 14 | 16 | 7.856 B | 32 B | ~2.090 | ~2,19 Mio. |
| *Ref. SLH-DSA-256s* | 32 | 2⁶⁴ | 64 | 8 | 14 | 22 | 16 | 29.792 B | 64 B | ~4.430 | ~3,28 Mio. |

Ohne Verifikationsbudget geht L1 auf 3.680 B, kostet dann aber ~3× mehr Prüfaufwand (w=256) – **verworfen**, weil schnelle Verifizierung (DoS-Schutz!) wichtiger ist als 48 Byte.

## 6. Ehrliche Einordnung „128 Bit Quantensicherheit“

- **n = 16 Byte (L1)** entspricht NIST-Kategorie 1 (wie AES-128). Gegen generische Grover-Urbildsuche ergeben sich nominell ~64 Bit Quantenaufwand; NIST bewertet Kategorie 1 dennoch als quantensicher, weil Grover praktisch kaum parallelisierbar ist.
- **Strikt 128 Bit gegen Grover** verlangt **n = 32 Byte (L5)** → ~16 KB Signaturen.
- Empfehlung: **L1 als Standardprofil**, L5 als Hochsicherheitsprofil. Diese Unterscheidung wird in Whitepaper und API offen dokumentiert.

## 7. Auswirkung auf Bitcoin (Schätzung, 1 Input / 2 Outputs, heutiger Witness-Rabatt)

| Signatur | vBytes/Tx | Tx pro Block (1 MvB) |
|---|---|---|
| Schnorr (P2TR) | ~154 | ~6.500 |
| SQG-256-L1 | ~1.078 | ~930 |
| SLH-DSA-128s | ~2.110 | ~470 |
| SQG-256-L5 | ~4.194 | ~240 |

PQ-Signaturen reduzieren den Durchsatz massiv. Das ist eine Eigenschaft aller hashbasierten Verfahren, kein Implementierungsfehler. Mögliche Gegenmaßnahmen (eigener Witness-Rabatt, Signaturaggregation) sind Konsensfragen → Phase 5.

## 8. Mining / SoloPool

Unverändert: SHA-256d-PoW, Blockheader, Nonce, Difficulty, Stratum V1/V2, ASICs, `submitblock`.
Notwendig: Coinbase-Output mit neuem Scripttyp (z. B. neue Witness-Version). Pool-Software muss nur das neue **Adressformat** parsen. Das **Ausgeben** solcher Outputs erfordert einen Soft Fork.

## 9. Offene Fragen für Phase 2

1. Vollständige Sicherheitsreduktion für die gewählten Parameter (Multi-Target, Tweakable-Hash-Annahmen).
2. Lohnen WOTS+C / FORS+C (Grinding-Varianten) weitere ~5–10 % Größenreduktion bei akzeptablem Signieraufwand?
3. Exakte Domain-Separation (Bitcoin-Netz, Script-Version, Parametersatz-ID).
4. Deterministische Schlüsselableitung aus BIP-32/BIP-39-Seed, ohne Wiederverwendung von Hypertree-Pfaden zwischen Geräten.
5. Hybrid-Modus Schnorr + SQG-256: Formate und Übergangsregeln.
6. Reale Messung mit SHA-NI / ARMv8-Crypto (Phase 4).

## Referenzen
- NIST FIPS 205 (SLH-DSA), FIPS 204 (ML-DSA), SP 800-208 (LMS/XMSS)
- Bernstein, Hülsing et al.: SPHINCS+ Submission, Round 3 Specification
- Hülsing: W-OTS+ (2013); Lamport (1979); Merkle (1989)
- RFC 8391 (XMSS), RFC 8554 (LMS)
