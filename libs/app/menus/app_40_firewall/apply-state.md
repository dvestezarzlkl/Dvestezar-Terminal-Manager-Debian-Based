# Firewall Apply state indicator

The main guarded Apply action compares the effective desired policy against the
currently loaded UFW `before.rules` / `before6.rules` every time the menu is
rendered.

States:

- `UP TO DATE` / `AKTUÁLNÍ`: effective local + cached Hub policy matches the
  currently loaded managed UFW blocks.
- `CHANGES PENDING` / `ČEKAJÍ ZMĚNY`: the desired policy differs from live
  UFW and still requires the explicit guarded local Apply action.
- `ERROR / CANNOT COMPARE` / `CHYBA / NELZE POROVNAT`: effective policy
  cannot be resolved safely, for example because of an orphan Node-RED binding.
  This state never performs any UFW mutation.

The indicator is read-only and is never persisted or cached. Saving a local or
Hub-delivered desired rule is therefore not equivalent to applying it. UFW
mutation remains restricted to the existing explicit guarded Apply workflow.
