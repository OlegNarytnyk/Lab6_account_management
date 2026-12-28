// Keep email tokens out of request URLs and remove the fragment from browser history.
const token = window.location.hash.slice(1);
if (token) {
  const field = document.getElementById("token-field");
  field.querySelector("input").value = token;
  field.hidden = true;
  history.replaceState(null, "", window.location.pathname);
}
