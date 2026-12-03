// Brightledger's pay form (app/templates/invoice.html). Shows the total with the discount
// code applied as it is typed, and puts that total in the form's total_cents field.
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("pay-form");
  if (form === null) {
    return;
  }
  const amountCents = Number(form.dataset.amountCents);
  const discounts = JSON.parse(form.dataset.discounts);
  const code = form.elements.namedItem("discount_code");
  const total = form.elements.namedItem("total_cents");
  const shown = document.getElementById("pay-total");

  const update = () => {
    const typed = code.value.trim().toUpperCase();
    const percent = Object.hasOwn(discounts, typed) ? discounts[typed] : 0;
    // Whole pence, rounded down.
    const cents = Math.floor((amountCents * (100 - percent)) / 100);
    total.value = String(cents);
    shown.textContent = `£${(cents / 100).toFixed(2)}`;
  };
  code.addEventListener("input", update);
  update();
});
