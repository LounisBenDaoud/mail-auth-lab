# 02 Spf Fail

**Titre** : Echec SPF

**Objectif** : Montrer que SPF identifie une IP d'envoi non autorisee pour le domaine de l'expediteur d'enveloppe.

**Configuration** : AUTH_MODE=spf. victim.test autorise uniquement ip4:172.28.0.10 ; l'attaquant emet depuis 172.28.0.66.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from alice@victim.test --header-from ceo@victim.test
```

## Attendu

- `spf=fail` `dkim=none` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=fail` `dkim=none` `dmarc=none`
- livraison : `inbox` (`inbox/ab7e995987864ab3ac3498b235e4279c.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : -

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=fail DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=fail, dkim=none, dmarc=none. Le message est tout de meme accepte : le mode SPF enregistre le resultat sans appliquer de rejet.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
