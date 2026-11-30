# Настройка сценария 7z (`7z a -mx=3 -p -mhe=on -snl`)

## 1. Подготовка Credentials в n8n

1. **Credential** — используйте существующий credential в n8n:
   - при входе по паролю: **SSH Password** (`sshPassword`)
   - при входе по ключу: **SSH Private Key** (`sshPrivateKey`)
2. **Password** — создайте новый credential типа **SSH+ Password**:
   - **Value**: пароль для шифрования архива 7z (одна непустая строка без переводов строки).

## 2. (Опционально) Получение `Host Key Fingerprint` SSH-сервера

Если нужно проверять подлинность SSH-сервера (при подключении через публичный интернет), получите SHA-256 отпечаток его ключа. Для локальной сети/VPN поле **Host Key Fingerprint** можно оставить пустым.

```bash
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub
# или удалённо:
ssh-keyscan -t ed25519 <host> 2>/dev/null | ssh-keygen -l -E sha256 -f -
```

Скопируйте часть вида `SHA256:...` (например, `SHA256:+HgefA+ldjtzuV/GmY4joWz7vx75nE8ZRJcVMcUtcsM`).

## 3. Параметры ноды **SSH+**

- **Credential**: ваш `SSH Password` / `SSH Private Key` credential
- **SSH Authentication**: `Password` или `Private Key`
- **Resource**: `Command`
- **Operation**: `Execute`
- **Options → Add option → Enable Password**: включите, чтобы сверху появилось обязательное поле **Password** (выберите ваш `SSH+ Password` credential с паролем от архива) и параметр **Pass Secret As**
- **Pass Secret As**: `Stdin` (по умолчанию)
- **Command** (Fixed или Expression):

  Фиксированная команда:
  ```sh
  7z a -mx=3 -p -mhe=on -snl /backups/photos.7z /srv/photos
  ```

  С выражением n8n для имени архива и даты:
  ```text
  ={{ '7z a -mx=3 -p -mhe=on -snl /backups/' + ($json.archiveName || 'photos') + '-' + $now.format('yyyy-MM-dd') + '.7z /srv/photos' }}
  ```

- **Working Directory**: по умолчанию `/` (можно указать другой рабочий каталог, например `/srv`).
- **Options → Add option → Host Key Fingerprint**: необязательно — при необходимости укажите `SHA256:...`.

## 4. Что происходит при запуске

1. Нода считывает credentials и проверяет, что `Value` — непустая одна строка без `\r`, `\n` и `\0`.
2. Подключается по SSH и сверяет публичный ключ сервера с `Host Key Fingerprint`.
3. Запускает команду без псевдотерминала (без PTY) и передаёт `<Value>\n` в `stdin`.
4. `7z` читает пароль один раз из `stdin` (`Enter password:`) и шифрует как данные, так и заголовки (`-mhe=on`).
5. При коде возврата `0` нода возвращает `{ "exitCode": 0, "stdout": "...", "stderr": "..." }`, причём любые совпадения с секретом автоматически заменяются на `[REDACTED]`.

Готовый шаблон воркфлоу для импорта: [7z-archive-workflow.example.json](./7z-archive-workflow.example.json).
