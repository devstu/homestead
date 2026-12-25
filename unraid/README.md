# Homestead on Unraid

Homestead looks after the Windows PCs in your home from your Unraid server. You get a dashboard with each PC's status, and can install updates, run commands, wake or sleep PCs, and see a weekly health check.

You need Unraid on an Intel or AMD processor, and administrator access to each PC.

## Know this first

- **It has full control of your PCs.** Anyone with the admin token can run anything on them as administrator. Keep the token private, and tell the people who use those PCs.
- **Keep it at home.** Never forward its ports on your router. The installer page has no password and gives out the code that lets a PC join. To use the dashboard while away, use Tailscale or another VPN.
- **Approve only PCs you set up yourself.** Any device on your network can ask to join and can use any name. It gets nothing until you approve it, so compare its approval code with the one on that PC's screen first. Set up PCs only on a network you trust, because the installer page is not encrypted.
- **The agent is not signed.** Windows may warn you about it. On Windows 11, a feature called Smart App Control blocks it completely until you turn it off, and some versions of Windows cannot turn it back on without a reset. The installer checks for this and stops before changing anything.

## 1. Give Unraid a fixed IP address

Reserve an address for Unraid in your router, or set a static one under **Settings > Network Settings**. The address is built into every PC's setup. If it changes later, the PCs lose contact and you have to run the installer on each one again.

## 2. Add the template

Open the Unraid terminal (the `>_` icon at the top right) and run:

```bash
curl -fL -o /boot/config/plugins/dockerMan/templates-user/my-homestead.xml https://raw.githubusercontent.com/devstu/homestead/main/unraid/homestead.xml
```

## 3. Start the server

1. On the **Docker** tab, click **Add Container**.
2. Under **Template**, choose **homestead**.
3. Set **Server address** to `https://`, your Unraid IP address, then `:8743`. For example: `https://192.168.1.10:8743`.
4. Click **Apply**. Turn on **Autostart** for the container afterward.

If the container stops right away, click its icon and then **Logs**. The last line says which setting is wrong.

## 4. Sign in

1. In the Unraid terminal, show your admin token:

```bash
cat /mnt/user/appdata/homestead/admin.token
```

2. Open `https://YOUR-UNRAID-IP:8743`. Your browser warns about the certificate, because the server made its own. Continue anyway.
3. Paste the token. Save it in your password manager.

## 5. Add your PCs

1. On the PC, open `http://YOUR-UNRAID-IP:8744` and follow the page. It takes about a minute, and ends by showing an approval code such as `K7QF-2MXB`.
2. In the dashboard, find the same code under **Waiting for Your Approval** and click **Approve**. If the codes differ, click **Reject**.

![A new PC waiting for approval, with its code and the Approve and Reject buttons](../docs/screenshots/approve.png)

The PC connects within a minute. Do one PC first and check that it shows as online before you do the rest.

For a Mac, open the same page on the Mac and use the command under **Mac and Linux**. Homestead can only read a Mac's status. A Mac does not update its agent by itself: run the same command again when you want a newer one.

Waking a sleeping PC over the network works only if Wake-on-LAN is turned on in that PC's BIOS and network card settings.

If you delete the agent's folder or reinstall it from scratch, the installer may say the PC is already enrolled with a different key. Remove that PC in the dashboard, then run the installer again and approve it again.

## Updating

![The dashboard's notice that a new version is available](../docs/screenshots/update.png)

The dashboard tells you when a new version is available and what changed. Then, on Unraid's **Docker** tab, click **Check for Updates** and update homestead.

Your PCs update themselves after that, one at a time. A PC that is off updates when it is next on. If a PC does not come back after its update, the others wait, and the dashboard tells you what to do.

To check for new versions, the server contacts GitHub once a day. You can turn that off, and the automatic PC updates too, in the container's advanced settings. With automatic updates off, open **Fleet Actions & Enrollment** in the dashboard and click **Self-Update All** instead.

## Backing up

Back up `/mnt/user/appdata/homestead`. It holds the server's identity, which every PC checks. If you lose it, start again at step 3 and run the installer on every PC.

## Removing

On each PC, open PowerShell as administrator and run:

```powershell
& "C:\ProgramData\Homestead\homestead-agent.exe" uninstall
Remove-Item "C:\ProgramData\Homestead" -Recurse
```

Then remove the container in Unraid and delete its `appdata` folder.
