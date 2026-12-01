# Nossa Promotora — CLT Multibancos (MVP 0.1)

Aplicação web responsiva para gestão de clientes, equipe e registro de solicitações de elegibilidade CLT.

## O que já funciona
- Login individual por e-mail e senha; perfis administrador e vendedor.
- Cadastro de vendedores pelo administrador.
- Cadastro de clientes com confirmação de autorização.
- CPF e data de nascimento criptografados em repouso (AES-256-GCM); índice HMAC para evitar duplicidade de CPF.
- Registro de solicitações e histórico de consultas.
- Painel com os sete bancos selecionados: Neon, BV, C6, PAN, BMG, Happy e Crefaz.
- Registro de auditoria de login, cadastro e solicitação.

## O que ainda NÃO funciona
Nenhum banco está conectado. O botão de consulta apenas registra internamente a solicitação e cria sete linhas com status `INTEGRATION_PENDING`. Não envia CPF para bancos, não consulta margem/vínculo e não retorna elegibilidade real. Para ativar cada banco serão necessários contrato/credenciamento, documentação oficial, credenciais e autorização do titular. Cada adaptador deverá ser implementado e testado separadamente.

## Executar localmente com Docker
1. Instale Docker Desktop e Docker Compose.
2. Copie `.env.example` para `.env`.
3. Gere duas chaves fortes:
   - `SESSION_SECRET`: texto aleatório com pelo menos 32 caracteres.
   - `DATA_ENCRYPTION_KEY`: `openssl rand -hex 32` (64 caracteres hexadecimais).
4. No `.env`, configure `DATABASE_URL` como `postgres://postgres:troque-esta-senha@localhost:5432/nossa_promotora` para execução sem Docker Compose, ou mantenha o valor de exemplo pois o Compose substitui a conexão dentro do container. Defina também `ADMIN_EMAIL` e `ADMIN_PASSWORD` (mínimo 12 caracteres).
5. No mesmo diretório, execute `docker compose up --build`.
6. Abra `http://localhost:3000` e entre com o e-mail/senha definidos no `.env`.

Altere imediatamente a senha inicial depois do primeiro acesso. Não publique `.env` nem compartilhe credenciais.

## Publicação em nuvem
Publique a imagem Docker em um serviço de aplicação/container e use um PostgreSQL gerenciado. Configure as variáveis de ambiente no cofre de segredos do provedor, HTTPS obrigatório, backups automáticos e política de retenção. Não use o banco de dados efêmero do container. Antes de operar com dados reais, faça revisão de segurança, teste de restauração, política de privacidade, aviso de tratamento, base legal e processo para atender solicitações dos titulares conforme LGPD.

## Próxima etapa: conectores bancários
Criar um módulo por instituição, com interface comum (`checkEligibility`) e estados distintos: `ELIGIBLE`, `NOT_ELIGIBLE`, `PENDING`, `UNAVAILABLE`, `ERROR`. Somente preencher `ELIGIBLE`/`NOT_ELIGIBLE` após resposta autenticada da API oficial ou plataforma parceira contratada. Nunca automatizar login/senha de internet banking nem contornar controles de acesso.

## Stack
Node.js 20, Express, PostgreSQL, sessões server-side, bcrypt, Helmet e frontend HTML/CSS/JS responsivo.
