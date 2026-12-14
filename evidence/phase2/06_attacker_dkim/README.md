# 06 Attacker Dkim

**Titre** : DKIM valide signe par le domaine de l'attaquant

**Objectif** : Montrer qu'une signature DKIM valide n'authentifie que le domaine signataire, pas l'adresse From.

**Configuration** : AUTH_MODE=dkim. d=attacker.test signe avec /keys/attacker_private.pem, From ceo@victim.test.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --dkim-domain attacker.test --selector selector1 --key /keys/attacker_private.pem
```

## Attendu

- `spf=none` `dkim=pass` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=none` `dkim=pass` `dmarc=none`
- livraison : `inbox` (`inbox/24efd6f90c004086bbb1e5d550731e26.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : attacker.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=none DKIM=pass DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - dkim=pass mais d=attacker.test ne s'aligne pas avec victim.test : DMARC rejettera ce message.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
