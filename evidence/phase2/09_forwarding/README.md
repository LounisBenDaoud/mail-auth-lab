# 09 Forwarding

**Titre** : Transfert (forwarding)

**Objectif** : Montrer que le transfert casse SPF mais preserve DKIM.

**Configuration** : AUTH_MODE=dmarc, p=reject. legit -> forwarder 172.28.0.20 -> receiver.

## Commande

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem --via 172.28.0.20
```

## Attendu

- `spf=fail` `dkim=pass` `dmarc=pass`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=fail` `dkim=pass` `dmarc=pass`
- livraison : `inbox` (`inbox/24b454c3b4ed41359e399c1abca84e40.eml`)
- code de sortie : `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : victim.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.20 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=fail car le recepteur voit l'IP du forwarder, dkim=pass car le contenu signe n'a pas change, dmarc=pass par alignement DKIM.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
