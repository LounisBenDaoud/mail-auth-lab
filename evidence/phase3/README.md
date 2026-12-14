# Phase 3 — Vérifications dans le monde réel

Trois sources de preuves, aucune ne nécessite de domaine à vous :

| Source | Ce que vous prouvez | Capture attendue |
|---|---|---|
| Un courriel Gmail vers une autre boîte | Un cas réel de `spf=pass dkim=pass dmarc=pass` | Capture d'écran de « Afficher l'original » |
| Mail-tester | Le score et le détail SPF/DKIM/DMARC | Capture d'écran du rapport |
| MXToolbox / dmarcian / Google Admin Toolbox | Comparaison de trois politiques publiques | Captures + tableau ci-dessous |

> Je ne peux pas exécuter ces étapes à votre place : elles demandent votre
> compte Gmail et un accès réseau. En revanche, les requêtes DNS publiques
> sont automatisées par `lookup_public_dns.sh` (voir plus bas) et le tableau
> d'observation est prêt à remplir.

---

## 1. En-têtes réels depuis Gmail

1. Envoyez un message depuis votre compte Gmail vers une autre boîte que vous
   contrôlez (Outlook, Proton, une seconde adresse Gmail…).
2. Dans la boîte de réception, ouvrez le message → menu `⋮` →
   **Afficher l'original**.
3. Cherchez le bloc `Authentication-Results:` et relevez :

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of ... designates ... as permitted sender) smtp.mailfrom=...;
       dkim=pass (test mode) header.i=@gmail.com header.s=... header.b=...;
       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com
```

4. Capturez cet écran : c'est votre **scénario 10 dans la vraie vie**.
   Comparez avec le laboratoire : mêmes trois mécanismes, mêmes valeurs,
   mais `Authentication-Results` écrit par Google et non par votre récepteur.

**À noter dans le rapport :** Gmail publie `p=none` pour `gmail.com`. Un
message parfaitement authentifié passe, mais cela montre qu'une politique
faible reste très répandue.

## 2. Mail-tester

1. Ouvrez <https://www.mail-tester.com>, notez l'adresse affichée.
2. Envoyez-leur un message depuis votre Gmail (ou depuis le laboratoire, si
   vous exposez le port 2525 — plus risqué, restez sur Gmail).
3. Revenez sur la page, cliquez **Vérifier votre score**.
4. Capturez : le score sur 10, la ligne SPF, la ligne DKIM (signature
   trouvée ou non), la ligne DMARC.

**Lecture :** si DKIM apparaît « signature non trouvée » alors que SPF passe,
c'est l'illustration réelle du scénario 3 : SPF valide, authenticité du From
non démontrée.

## 3. Comparaison de trois domaines publics

Objectif : montrer que la protection dépend de la **politique publiée**, pas
seulement de la présence des mécanismes.

```bash
chmod +x phase3/lookup_public_dns.sh
./phase3/lookup_public_dns.sh | tee phase3/dns_lookups.txt
```

Puis complétez avec les interfaces web (captures d'écran) :

- **MXToolbox** → <https://mxtoolbox.com/SuperTool.aspx> → `SPF`, puis `DMARC`
- **dmarcian** → <https://dmarcian.com/dmarc-inspector/>
- **Google Admin Toolbox** → <https://toolbox.googleapps.com/apps/checkmx/>

### Tableau à remplir

| Domaine | Catégorie | SPF | DKIM | DMARC `p=` | `rua` | `pct` | Commentaire |
|---|---|---|---|---|---|---|---|
| `gmail.com` | fort (grand public) | | | | | | |
| `google.com` | fort | | | | | | |
| `paypal.com` | fort (cible de phishing) | | | | | | |
| `example.com` | faible (aucun DMARC) | | | | | | |
| *domaine de votre école* | réel | | | | | | |

### Grille de lecture

| Ce que vous voyez | Interprétation | Lien avec le laboratoire |
|---|---|---|
| `p=none` | Surveillance seule : un message usurpé est livré | Scénario 7a |
| `p=quarantine` | Message suspect isolé | Scénario 7b |
| `p=reject` | Rejet SMTP | Scénario 7c |
| `pct=50` | La politique n'est appliquée qu'à 50 % du courrier | Limite réelle de DMARC |
| `sp=` différent de `p=` | Politique distincte pour les sous-domaines | Angle d'attaque par sous-domaine |
| Aucun `_dmarc` | Aucune protection DMARC : SPF/DKIM ne sont que consultatifs | Scénarios 1 à 3 |
| DKIM absent | L'alignement ne peut venir que de SPF → transfert cassé | Scénarios 8 et 9 |

---

## Ce qui va dans le rapport

- Figure : capture « Afficher l'original » de Gmail (scénario 10 réel).
- Figure : capture du rapport Mail-tester.
- Tableau : les trois domaines comparés, avec la politique observée.
- Deux phrases de conclusion : la protection dépend de la politique publiée ;
  une politique `none` rend DMARC décoratif.
