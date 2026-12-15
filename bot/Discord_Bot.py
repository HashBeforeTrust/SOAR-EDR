"""Discord analyst decisions for a single-user LimaCharlie lab."""
import asyncio
import hmac
import os
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
import discord
from dotenv import load_dotenv


def required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"Missing setting {name}")
    return value


def field(data, key, limit=180):
    value = str(data.get(key) or "").strip() or "—"
    value = discord.utils.escape_markdown(value)
    return value if len(value) <= limit else value[:limit - 1] + "…"


def make_embed(data):
    link = data.get("limacharlie_link")
    url = None
    if isinstance(link, str) and len(link) <= 1024:
        try:
            parsed = urlsplit(link)
            if (parsed.scheme == "https" and parsed.netloc in
                    {"app.limacharlie.io", "limacharlie.io"} and
                    not any(c.isspace() for c in link)):
                url = link
        except ValueError:
            pass
    embed = discord.Embed(title=field(data, "alert_name", 120), url=url,
                          colour=discord.Colour.red())
    for name, key, length in [
        ("Host", "host", 160), ("User", "user", 140), ("Severity", "severity", 40),
        ("MITRE ATT&CK", "mitre", 80), ("Event", "event_type", 80),
        ("Internal IP", "internal_ip", 60), ("External IP", "external_ip", 60),
        ("File path", "file", 420), ("SHA256", "sha256", 80),
        ("Parent process", "parent_process", 350), ("Command line", "command_line", 500),
    ]:
        embed.add_field(name=name, value=field(data, key, length), inline=length < 200)
    return embed


async def send_decision(action, target, interaction):
    payload = dict(target, action=action, discord_user_id=str(interaction.user.id),
                   discord_user=str(interaction.user),
                   decision_id=str(interaction.message.id))
    headers = {"Authorization": "Bearer " + required("TINES_DECISION_SECRET")}
    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(required("TINES_DECISION_WEBHOOK"), json=payload,
                                headers=headers, allow_redirects=False) as response:
            return 200 <= response.status < 300


class IsolationView(discord.ui.View):
    def __init__(self, analyst, target):
        super().__init__(timeout=600)
        self.analyst = analyst
        self.target = target
        self.claimed = False
        self.message = None

    def disable(self):
        for button in self.children:
            button.disabled = True

    async def on_timeout(self):
        self.disable()
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass

    async def decide(self, interaction, action):
        if interaction.user.id != self.analyst:
            await interaction.response.send_message("Brak uprawnień.", ephemeral=True)
            return
        if self.claimed or self.is_finished():
            await interaction.response.send_message("Decyzja niedostępna.", ephemeral=True)
            return
        # Claim before the first await on the authorized path (single event loop).
        self.claimed = True
        self.disable()
        try:
            await interaction.response.edit_message(view=self)
        except discord.HTTPException:
            self.claimed = False
            for button in self.children:
                button.disabled = False
            return
        self.stop()
        try:
            accepted = await send_decision(action, self.target, interaction)
        except (aiohttp.ClientError, asyncio.TimeoutError):
            accepted = False
        if not accepted:
            result = "Brak potwierdzenia. Sprawdź historię Tines i stan hosta przed ponowieniem."
        elif action == "isolate":
            result = "Tines przyjął żądanie izolacji. Sprawdź wynik w LimaCharlie."
        else:
            result = "Tines przyjął decyzję „Nie izoluj”."
        await interaction.followup.send(result)

    @discord.ui.button(label="Izoluj maszynę", style=discord.ButtonStyle.danger)
    async def isolate(self, interaction, button):
        await self.decide(interaction, "isolate")

    @discord.ui.button(label="Nie izoluj", style=discord.ButtonStyle.success)
    async def skip(self, interaction, button):
        await self.decide(interaction, "no_isolate")


def create_app(client, analyst, secret):
    if not secret.strip():
        raise ValueError("Empty TINES_SECRET")

    async def alert(request):
        provided = request.headers.get("X-Tines-Secret", "")
        if not hmac.compare_digest(provided.encode(), secret.encode()):
            return web.json_response({"error": "unauthorized"}, status=401)
        try:
            data = await request.json()
        except (ValueError, LookupError, web.HTTPBadRequest):
            return web.json_response({"error": "invalid json"}, status=400)
        if not isinstance(data, dict) or not any(
            isinstance(data.get(k), str) and data[k].strip()
            for k in ("alert_name", "host", "file")
        ):
            return web.json_response({"error": "invalid alert"}, status=400)

        embed = make_embed(data)
        target = {"sid": data.get("sensor_sid"), "oid": data.get("oid"),
                  "host": data.get("host")}
        view = None
        if all(isinstance(v, str) and v.strip() and len(v) <= 160 for v in target.values()):
            view = IsolationView(analyst, target)
            embed.set_footer(text="Decyzja dostępna przez 10 minut")
        else:
            embed.set_footer(text="Tylko podgląd • brakuje poprawnego hosta, SID lub OID")
        try:
            user = await client.fetch_user(analyst)
            message = await user.send(embed=embed, view=view, allowed_mentions=discord.AllowedMentions.none())
            if view:
                view.message = message
        except discord.HTTPException:
            return web.json_response({"error": "discord delivery failed"}, status=502)
        return web.json_response({"status": "alert_sent"})

    app = web.Application(client_max_size=128 * 1024)
    app.router.add_post("/tines-alert", alert)
    return app


class AlertClient(discord.Client):
    async def setup_hook(self):
        app = create_app(self, int(required("DISCORD_USER_ID")), required("TINES_SECRET"))
        self.runner = web.AppRunner(app, access_log=None)
        await self.runner.setup()
        await web.TCPSite(self.runner, "0.0.0.0", int(os.getenv("PORT", "8080"))).start()

    async def close(self):
        if hasattr(self, "runner"):
            await self.runner.cleanup()
        await super().close()


if __name__ == "__main__":
    load_dotenv()
    required("TINES_DECISION_SECRET")
    if urlsplit(required("TINES_DECISION_WEBHOOK")).scheme != "https":
        raise ValueError("TINES_DECISION_WEBHOOK requires HTTPS")
    AlertClient(intents=discord.Intents.none()).run(required("DISCORD_TOKEN"))
