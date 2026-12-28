// Link previews can open the page, but only a form submission activates the account.
const token = window.location.hash.slice(1);
if (token) {
  const field = document.getElementById("token-field");
  field.querySelector("input").value = token;
  field.hidden = true;
  history.replaceState(null, "", window.location.pathname);
}
