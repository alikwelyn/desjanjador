# Serviço de ativação

O serviço `desjanjador-enrollment` atende HTTPS na porta 8443 da VPS e guarda dez vagas em SQLite. A chave do Windows é gerada localmente. A VPS registra somente o hash do código e a chave pública do WireGuard. O banco persiste as vagas nos reinícios e recompõe os peers quando o serviço inicia.

Na infraestrutura da release, o serviço gerencia `wg-djprod` e usa os IPs `10.66.49.2` a `10.66.49.11`. As regras de encaminhamento e NAT devem corresponder a esse intervalo. Mantenha a interface exclusiva para as vagas gerenciadas.

Instale `enroll.py` em `/opt/desjanjador-enrollment` e a unit em `/etc/systemd/system`. Prepare `server.pem` e `server.key` em `/etc/desjanjador-enrollment`. O certificado precisa ter o IP da VPS no SAN e corresponder à CA incorporada no cliente. O arquivo da chave privada e o banco devem ficar acessíveis somente ao administrador do servidor.

Em um banco vazio, gere o lote inicial a partir de um terminal administrativo.

```bash
sudo install -d -m 0700 /var/lib/desjanjador-enrollment
sudo python3 /opt/desjanjador-enrollment/enroll.py issue /var/lib/desjanjador-enrollment/codigos-privados.txt
sudo systemctl daemon-reload
sudo systemctl enable --now desjanjador-enrollment.service
```

Faça backup do banco junto com a operação do relay. Os códigos são segredos de uso individual. O comando de emissão recusa um banco com vagas já emitidas.
