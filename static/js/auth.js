/**
 * Security Auth Forms Interactive Logic
 */
document.addEventListener("DOMContentLoaded", () => {
    // Password Strength Meter
    const pwdInput = document.getElementById("password");
    const strengthBar = document.getElementById("strengthBar");

    if (pwdInput && strengthBar) {
        pwdInput.addEventListener("input", (e) => {
            const val = e.target.value;
            let score = 0;

            if (val.length >= 8) score++;
            if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score++;
            if (/\d/.test(val) && /[@$!%*?&#^()_\-+=]/.test(val)) score++;

            strengthBar.className = "strength-bar";
            if (val.length === 0) {
                strengthBar.style.width = "0%";
            } else if (score === 1) {
                strengthBar.classList.add("strength-weak");
            } else if (score === 2) {
                strengthBar.classList.add("strength-medium");
            } else if (score === 3) {
                strengthBar.classList.add("strength-strong");
            }
        });
    }

    // Eye Toggle Password Visibility
    const toggles = document.querySelectorAll(".password-toggle");
    toggles.forEach(toggle => {
        toggle.addEventListener("click", () => {
            const targetId = toggle.getAttribute("data-target");
            const inputField = document.getElementById(targetId);
            
            if (inputField) {
                if (inputField.type === "password") {
                    inputField.type = "text";
                    toggle.classList.remove("fa-eye");
                    toggle.classList.add("fa-eye-slash");
                } else {
                    inputField.type = "password";
                    toggle.classList.remove("fa-eye-slash");
                    toggle.classList.add("fa-eye");
                }
            }
        });
    });
});
