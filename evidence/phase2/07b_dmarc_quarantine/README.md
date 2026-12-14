# 07B Dmarc Quarantine

**Titre** : DMARC p=quarantine

**Objectif** : Verifier que la politique quarantaine isole le message.

**Configuration** : AUTH_MODE=dmarc, _dmarc.victim.test = p=quarantine, serial SOA incremente.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Attendu

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `quarantine`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `quarantine` (`quarantine/d14c20d121de46d9930c8445f1fd7b0c.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : attacker.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=quarantine DESTINATION=/mail/quarantine
```

## Verdict

**CONFORME** - spf=pass, dkim=pass, dmarc=fail, message deplace dans mail/quarantine/.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `quarantine/` : 1 message(s)
