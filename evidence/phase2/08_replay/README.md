# 08 Replay

**Titre** : Rejeu d'un message signe legitime

**Objectif** : Montrer que DKIM ne protege pas contre le rejeu : une signature valide reste valide quand on renvoie le message.

**Configuration** : AUTH_MODE=dmarc, p=reject. L'attaquant renvoie le .eml original du scenario 4 en changeant seulement l'enveloppe.

## Commande

```
$ docker compose exec attacker python send.py --replay /mail/outgoing/scenario04_valid_dkim.eml --envelope-from alice@victim.test --to replay@receiver.test
```

## Attendu

- `spf=fail` `dkim=pass` `dmarc=pass`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=fail` `dkim=pass` `dmarc=pass`
- livraison : `inbox` (`inbox/28f448c892d44d56aed18ac835dc7d01.eml`)
- code de sortie : `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : victim.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=pass DMARC=pass POLICY=reject DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=fail (IP de l'attaquant), dkim=pass (signature d'origine intacte), dmarc=pass par alignement DKIM : le message est delivre malgre SPF en echec.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
