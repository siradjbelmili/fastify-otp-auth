import { buildApp } from './app.js';

const otpPepper = process.env.OTP_PEPPER;
const accessTokenSecret = process.env.ACCESS_TOKEN_SECRET;

if (!otpPepper || otpPepper.length < 32 || !accessTokenSecret || accessTokenSecret.length < 32) {
  console.error('Set OTP_PEPPER and ACCESS_TOKEN_SECRET (32+ characters each). See .env.example');
  process.exit(1);
}

const app = buildApp({ otpPepper, accessTokenSecret, logger: true });
const port = Number(process.env.PORT ?? 3000);

app.listen({ port, host: '0.0.0.0' }).catch((error) => {
  app.log.error(error);
  process.exit(1);
});
