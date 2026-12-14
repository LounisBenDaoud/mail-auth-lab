# 03 Spf Pass Spoofed

**Titre** : SPF en succes avec un From falsifie

**Objectif** : Montrer qu'un SPF valide ne garantit pas l'authenticite de l'adresse From visible.

**Configuration** : AUTH_MODE=spf. MAIL FROM attacker@attacker.test (autorise par le SPF de attacker.test), From ceo@victim.test.

## Commande

```
$ docker compose exec attacker python send.py --envelope-from attacker@attacker.test --header-from ceo@victim.test --subject Invoice\ approval
```

## Attendu

- `spf=pass` `dkim=none` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=pass` `dkim=none` `dmarc=none`
- livraison : `inbox` (`inbox/3c328aa1f71a47ac96a775985c2471f4.eml`)
- code de sortie : `0`
- `From:` ceo@victim.test - `Subject:` Invoice approval
- domaine signataire DKIM `d=` : -

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.66 MAIL_FROM=attacker@attacker.test HEADER_FROM=victim.test SPF=pass DKIM=none DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - spf=pass mais les domaines d'enveloppe et d'en-tete different. C'est precisement ce que DMARC corrige avec l'alignement.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
