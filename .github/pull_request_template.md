## What changed and why

## Security checklist
- [ ] No secrets, passwords or API keys in the code or in .env.example
- [ ] New pages check the login and the owner (users must only reach their own data)
- [ ] User input is validated and output is escaped
- [ ] Tests added or updated, and `python manage.py test` passes
- [ ] `bandit` and `pip-audit` show nothing new (see docs/SDLC.md)
- [ ] README or docs updated if behaviour changed
