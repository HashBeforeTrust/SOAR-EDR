"""Network-free Discord and Tines doubles with a local aiohttp server."""
import asyncio
import json
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp.test_utils import TestClient, TestServer
from bot import Discord_Bot as bot


ALERT = dict(host="lab", sensor_sid="sensor", oid="org", alert_name="Test",
             mitre="T1059.001", file="C:/demo", severity="high")


class WebhookTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = AsyncMock()
        self.http = TestClient(TestServer(bot.create_app(self.client, 7, "test")))
        await self.http.start_server()
        self.addAsyncCleanup(self.http.close)
        self.headers = {"X-Tines-Secret": "test"}

    async def test_secret(self):
        for headers in ({}, {"X-Tines-Secret": "bad"}):
            resp = await self.http.post("/tines-alert", headers=headers, json=ALERT)
            self.assertEqual(resp.status, 401)
        self.client.fetch_user.assert_not_called()

    async def test_invalid_json(self):
        for body in ("{", "[]", "null", "{}"):
            resp = await self.http.post("/tines-alert", headers={**self.headers, "Content-Type": "application/json"},
                                        data=body)
            self.assertEqual(resp.status, 400)
        self.client.fetch_user.assert_not_called()

    async def test_body_limit(self):
        resp = await self.http.post("/tines-alert", headers=self.headers,
                                    json={"file": "x" * 140000})
        self.assertEqual(resp.status, 413)

    async def test_embed(self):
        resp = await self.http.post("/tines-alert", headers=self.headers, json=ALERT)
        self.assertEqual(resp.status, 200)
        self.client.fetch_user.assert_awaited_once_with(7)
        kwargs = self.client.fetch_user.return_value.send.await_args.kwargs
        self.assertIsInstance(kwargs['view'], bot.IsolationView)
        self.assertEqual(kwargs['embed'].title, 'Test')
        values = {f.name: f.value for f in kwargs['embed'].fields}
        self.assertEqual(values['MITRE ATT&CK'], ALERT['mitre'])
        self.assertEqual(values['File path'], ALERT['file'])

    async def test_read_only(self):
        for key in ('sensor_sid', 'oid', 'host'):
            data = ALERT.copy()
            del data[key]
            resp = await self.http.post("/tines-alert", headers=self.headers, json=data)
            self.assertEqual(resp.status, 200)
            self.assertIsNone(self.client.fetch_user.return_value.send.await_args.kwargs['view'])

    def test_long_fields(self):
        embed = bot.make_embed(dict(ALERT, command_line='x' * 10000,
                                    limacharlie_link='https://app.limacharlie.io.example.org'))
        self.assertIsNone(embed.url)
        self.assertLessEqual(len(embed), 6000)
        self.assertLessEqual(max(len(f.value) for f in embed.fields), 1024)

    def test_tines_mapping(self):
        story = Path(__file__).resolve().parents[1] / 'tines/hbt-soar-edr.json'
        actions = json.loads(story.read_text(encoding="utf-8"))['agents']
        payload, = [a['options']['payload'] for a in actions if a['name'] == 'HTTP Request']
        self.assertEqual(payload['mitre'], '<<retrieve_detections.body.detect_mtd.technique>>')
        self.assertTrue(set(ALERT).issubset(payload))


class DecisionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.view = bot.IsolationView(7, dict(host='lab', sid='sensor', oid='org'))
        self.interaction = MagicMock()
        self.interaction.user.id = 7
        self.interaction.response = AsyncMock()
        self.interaction.followup = AsyncMock()
        self.send = AsyncMock(return_value=True)
        mock = patch.object(bot, 'send_decision', self.send)
        mock.start()
        self.addCleanup(mock.stop)

    async def test_unauthorized(self):
        self.interaction.user.id = 3
        await self.view.decide(self.interaction, 'isolate')
        self.send.assert_not_called()
        self.assertFalse(self.view.claimed)

    async def test_concurrent(self):
        self.interaction.response.edit_message.side_effect = self.pause
        await asyncio.gather(*(self.view.decide(self.interaction, action)
                               for action in ('isolate', 'no_isolate')))
        self.send.assert_awaited_once()
        self.assertTrue(all(b.disabled for b in self.view.children))

    async def pause(self, **kwargs):
        await asyncio.sleep(0)

    async def test_decline(self):
        await self.view.skip.callback(self.interaction)
        self.assertEqual(self.send.await_args.args[0], 'no_isolate')

    async def test_timeout(self):
        self.send.side_effect = asyncio.TimeoutError()
        await self.view.isolate.callback(self.interaction)
        self.assertIn('Brak potwierdzenia', self.interaction.followup.send.await_args.args[0])
        self.assertTrue(self.view.claimed)

    async def test_expired_buttons(self):
        self.view.message = AsyncMock()
        await self.view.on_timeout()
        self.assertTrue(all(b.disabled for b in self.view.children))
        self.view.message.edit.assert_awaited_once()
