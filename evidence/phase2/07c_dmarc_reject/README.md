# 07C Dmarc Reject

**Titre** : DMARC p=reject

**Objectif** : Verifier que la politique rejet provoque un refus SMTP.

**Configuration** : AUTH_MODE=dmarc, _dmarc.victim.test = p=reject, serial SOA incremente.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Attendu

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `rejected`
- code de sortie de l'expediteur : `1`

## Observé

- `spf=pass` `dkim=pass` `dmarc=fail`
- livraison : `rejected` (`rejected/80ab4d3d76b640b79eecc50457a3c2aa.eml`)
- code de sortie : `1`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : attacker.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=pass DMARC=fail POLICY=reject DESTINATION=/mail/rejected
```

## Verdict

**CONFORME** - spf=pass, dkim=pass, dmarc=fail, reponse 550 5.7.1 DMARC policy rejection et code de sortie 1 cote expediteur. La copie annotée reste dans mail/rejected/.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `rejected/` : 1 message(s)
