const refresh = document.getElementById("refresh-captcha");
const fields = refresh.form.elements;
const help = document.getElementById("captcha-help");

refresh.hidden = false;
refresh.addEventListener("click", async () => {
  refresh.disabled = true;
  try {
    const response = await fetch(refresh.dataset.url, {
      method: "POST",
      body: new URLSearchParams({
        csrf: fields.csrf.value,
        captcha_id: fields.captcha_id.value,
      }),
    });
    if (!response.ok) throw new Error(response.status);
    const challenge = await response.json();
    document.getElementById("captcha-image").src = challenge.image;
    fields.captcha_id.value = challenge.id;
    fields.captcha.value = "";
    help.textContent = "Код оновлено. Введіть 5 символів без урахування регістру.";
    fields.captcha.focus();
  } catch {
    help.textContent = "Не вдалося оновити код. Перезавантажте сторінку.";
  } finally {
    refresh.disabled = false;
  }
});
