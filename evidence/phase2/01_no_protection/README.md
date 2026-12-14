# 01 No Protection

**Titre** : Aucune protection, adresse From falsifiee

**Objectif** : Montrer que SMTP accepte un expediteur visible falsifie quand aucune verification n'est activee.

**Configuration** : AUTH_MODE=none. Aucun controle SPF, DKIM ou DMARC.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --subject Urgent\ payment\ request --body Please\ process\ this\ payment\ immediately.
```

## Attendu

- `spf=none` `dkim=none` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=none` `dkim=none` `dmarc=none`
- livraison : `inbox` (`inbox/cc0490eb5ada49a6906bad942fc42505.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Urgent payment request
- domaine signataire DKIM `d=` : -

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=none DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - Le message arrive en boite de reception avec spf=none, dkim=none, dmarc=none. L'adresse affichee est ceo@victim.test alors que l'expediteur d'enveloppe est attacker@attacker.test.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
