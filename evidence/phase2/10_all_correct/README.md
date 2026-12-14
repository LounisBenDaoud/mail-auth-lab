# 10 All Correct

**Titre** : Configuration entièrement correcte

**Objectif** : Montrer qu'un message authentifie et aligne passe malgre une politique p=reject.

**Configuration** : AUTH_MODE=dmarc, p=reject, SPF ip4:172.28.0.10, cle DKIM publiee correctement.

## Commande

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem
```

## Attendu

- `spf=pass` `dkim=pass` `dmarc=pass`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=pass` `dkim=pass` `dmarc=pass`
- livraison : `inbox` (`inbox/0248c789cd2141188d55b2c8ce432d05.eml`)
- code de sortie : `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : victim.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=pass, dkim=pass, dmarc=pass, livraison en inbox.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
