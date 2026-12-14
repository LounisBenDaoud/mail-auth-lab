# 07A Dmarc None

**Titre** : DMARC p=none

**Objectif** : Observer la politique de surveillance : le message non aligne est accepte mais journalise.

**Configuration** : AUTH_MODE=dmarc, _dmarc.victim.test = p=none. Attaque identique aux scenarios 3 et 6 combinees.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Attendu

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `inbox` (`inbox/e9ed9815abc945faa3b0b7f714cb3207.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : attacker.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=pass, dkim=pass, dmarc=fail, livraison en inbox.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
