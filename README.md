# NetGuard

Соберите проект командой `make` и запустите `./build/bin/netguard` из пользовательского сеанса.

## Полный режим захвата

Если у приложения уже есть `CAP_NET_RAW`, полный режим включается автоматически. В остальных случаях установите системный компонент и правило PolicyKit после сборки. Обе команды установки выполняет администратор.

```bash
sudo install -D -o root -g root -m 0755 build/bin/netguard-capture /usr/libexec/netguard-capture
sudo install -D -o root -g root -m 0644 packaging/org.netguard.capture.policy /usr/share/polkit-1/actions/org.netguard.capture.policy
```

Кнопка «Полный режим» запрашивает аутентификацию администратора через PolicyKit. При изменении компонента `netguard-capture` повторите его установку после сборки.
