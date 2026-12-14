# 04 Valid Dkim

**Titre** : Signature DKIM valide

**Objectif** : Montrer une verification DKIM nominale de bout en bout.

**Configuration** : AUTH_MODE=dkim. Envoi depuis legit (172.28.0.10), signature d=victim.test, s=selector1, cle /keys/victim_private.pem, cle publique publiee dans selector1._domainkey.victim.test.

## Commande

```
$ docker compose exec legit python send.py --envelope-from alice@victim.test --header-from alice@victim.test --dkim-domain victim.test --selector selector1 --key /keys/victim_private.pem
```

## Attendu

- `spf=none` `dkim=pass` `dmarc=none`
- livraison : `inbox`
- code de sortie de l'expediteur : `0`

## Observé

- `spf=none` `dkim=pass` `dmarc=none`
- livraison : `inbox` (`inbox/de7ab9259ff44ad68fa277587210564f.eml`)
- code de sortie : `0`
- `From:` alice@victim.test - `Subject:` Mail authentication laboratory
- domaine signataire DKIM `d=` : victim.test

Ligne de journal du recepteur :

```
receiver  | IP=172.28.0.10 MAIL_FROM=alice@victim.test HEADER_FROM=victim.test SPF=none DKIM=pass DMARC=none POLICY=none DESTINATION=/mail/inbox
```

## Verdict

**CONFORME** - dkim=pass. La signature couvre from, to et subject et le hash du corps correspond : la cle publique publiee est bien la moitie publique de la cle de signature.

## Pieces jointes

- `meta.txt` : oui
- `dns.txt` : oui
- `command.txt` : oui
- `command-output.txt` : oui
- `exit-status.txt` : oui
- `receiver.log` : oui
- `inbox/` : 1 message(s)
