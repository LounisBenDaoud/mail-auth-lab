# 05 Dkim Tampered

**Titre** : Corps modifie apres signature

**Objectif** : Montrer que toute modification du corps invalide la signature (hash du corps).

**Configuration** : AUTH_MODE=dkim. Le corps est signe puis remplace par --tamper avant l'envoi.

## Commande

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem --tamper
```

## Attendu

- `spf=none` `dkim=fail` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=none` `dkim=fail` `dmarc=none`
- livraison : `inbox` (`inbox/c65076f0c5384c1ebfedba174d640c36.eml`)
- code de sortie : `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : victim.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=none DKIM=fail DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - dkim=fail alors que le domaine signataire est correct : seul le hash du corps differe.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
