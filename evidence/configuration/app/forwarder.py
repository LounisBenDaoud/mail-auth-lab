
import smtplib
import asyncio

from aiosmtpd.controller import Controller


RECEIVER = "172.28.0.30"
PORT = 2525


class ForwardHandler:

    async def handle_DATA(self, server, session, envelope):

        try:
            with smtplib.SMTP(RECEIVER, PORT) as smtp:

                smtp.sendmail(
                    envelope.mail_from,
                    envelope.rcpt_tos,
                    envelope.original_content
                )

            print(
                f"Forwarded message from {envelope.mail_from}"
            )

            return "250 2.0.0 Message forwarded"

        except Exception as error:

            print(f"Forwarding error: {error}")

            return "451 4.4.0 Forwarding failed"


controller = Controller(
    ForwardHandler(),
    hostname="0.0.0.0",
    port=2525
)

controller.start()

print("Forwarder SMTP server started")

try:
    asyncio.get_event_loop().run_forever()
except KeyboardInterrupt:
    controller.stop()
