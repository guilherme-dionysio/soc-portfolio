AUDIT REPORT — trufflesecurity/test_keys
tool -  TruffleHog 3.94.2
date - 2026-04-04

[F-01] AWS Access Key:
Tipo:    AWS Access Key ID
Secret:  AKIA************IFXG
Arquivo: keys, Linha 4
Commit:  fbc14303...
Conta:   595918****  (canarytokens.org)
Status:  ⚠️  unverified — canary token inativo

[F-02] AWS Access Key:
Tipo:    AWS Access Key ID
Secret:  AKIA************AM2
Arquivo: new_key, Linha 2
Commit:  0416560b...
Conta:   052310****
ARN:     arn:aws:iam::052310****:user/canarytokens.com@@[redacted]
Status:  ✅ verified — canary token ativo

[F-03] SSH Private Key:
Tipo:    OpenSSH Private Key (RSA 3072-bit, AES256-CTR)
Secret:  [REDACTED ]
Arquivo: keys, Linha 6
Commit:  77b2a3e5...
Status:  ⚠️  unverified

[F-04] Credencial HTTP em URL:
Tipo:    URI com credenciais embarcadas
Secret:  https://admin:****@the-internet.herokuapp.com
Arquivo: keys, Linha 3
Commit:  77b2a3e5...
Status:  ✅ verified — endpoint ativo, credenciais expostas

Resumo:
Total findings : 4
Verified ativos: 2  (F-02, F-04)
Unverified     : 2  (F-01, F-03)
Canary tokens  : 2  (intencionais — repo de teste)

Risco geral: BAIXO — repo de teste intencional, credenciais são canary tokens
Recomendação: em repo real, usar git-filter-repo para purgar histórico
              e rotacionar todas as credenciais expostas imediatamente
