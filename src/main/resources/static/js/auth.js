/**
 * Module 1 Frontend Logic: Login and Registration forms with validation
 * and live password strength checklist.
 */
document.addEventListener("DOMContentLoaded", () => {
    wirePasswordToggles();

    const loginForm = document.getElementById("loginForm");
    if (loginForm) {
        initLoginForm(loginForm);
    }

    const registerForm = document.getElementById("registerForm");
    if (registerForm) {
        initRegisterForm(registerForm);
    }
});

function wirePasswordToggles() {
    document.querySelectorAll(".toggle-password").forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-target");
            const input = document.getElementById(targetId);
            if (!input) return;
            const reveal = input.type === "password";
            input.type = reveal ? "text" : "password";
            btn.textContent = reveal ? "Hide" : "Show";
        });
    });
}

function showAlert(id, message, type = "error") {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = message;
    el.className = `alert alert-${type}`;
    el.classList.remove("hidden");
}

function clearAlert(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.add("hidden");
    el.textContent = "";
}

function setLoading(button, isLoading, defaultLabel, loadingLabel) {
    button.disabled = isLoading;
    button.textContent = isLoading ? loadingLabel : defaultLabel;
}

function initLoginForm(form) {
    const submitBtn = document.getElementById("loginSubmitBtn");
    const params = new URLSearchParams(window.location.search);
    if (params.get("registered") === "true") {
        showAlert("authAlert", "Registration successful. Sign in with your new account.", "success");
    } else if (params.get("logout") === "true") {
        showAlert("authAlert", "You have been logged out securely.", "success");
    }

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearAlert("authAlert");

        const email = document.getElementById("email").value.trim();
        const password = document.getElementById("password").value;

        if (!email || !password) {
            showAlert("authAlert", "Please enter both your email address and password.");
            return;
        }

        setLoading(submitBtn, true, "Sign In", "Signing in...");
        try {
            await Api.postJson("/api/auth/login", { email, password });
            window.location.href = "/dashboard";
        } catch (err) {
            showAlert("authAlert", err.message || "Invalid email or password.");
            setLoading(submitBtn, false, "Sign In", "Signing in...");
        }
    });
}

function initRegisterForm(form) {
    const submitBtn = document.getElementById("registerSubmitBtn");
    const passwordInput = document.getElementById("password");
    const ruleLength = document.getElementById("ruleLength");
    const ruleUpper = document.getElementById("ruleUpper");
    const ruleLower = document.getElementById("ruleLower");
    const ruleDigit = document.getElementById("ruleDigit");
    const ruleSpecial = document.getElementById("ruleSpecial");

    const updateRules = (value) => {
        ruleLength.classList.toggle("valid", value.length >= 8);
        ruleUpper.classList.toggle("valid", /[A-Z]/.test(value));
        ruleLower.classList.toggle("valid", /[a-z]/.test(value));
        ruleDigit.classList.toggle("valid", /\d/.test(value));
        ruleSpecial.classList.toggle("valid", /[^A-Za-z\d]/.test(value));
    };

    passwordInput.addEventListener("input", () => updateRules(passwordInput.value));

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearAlert("authAlert");

        const fullName = document.getElementById("fullName").value.trim();
        const email = document.getElementById("email").value.trim();
        const password = passwordInput.value;
        const confirmPassword = document.getElementById("confirmPassword").value;

        if (fullName.length < 2) {
            showAlert("authAlert", "Full name must be at least 2 characters.");
            return;
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            showAlert("authAlert", "Please enter a valid email address.");
            return;
        }
        if (password.length < 8
            || !/[A-Z]/.test(password)
            || !/[a-z]/.test(password)
            || !/\d/.test(password)
            || !/[^A-Za-z\d]/.test(password)) {
            showAlert("authAlert", "Please satisfy all password requirements listed below.");
            return;
        }
        if (password !== confirmPassword) {
            showAlert("authAlert", "Password and confirm password do not match.");
            return;
        }

        setLoading(submitBtn, true, "Create Account", "Creating account...");
        try {
            await Api.postJson("/api/auth/register", {
                fullName,
                email,
                password,
                confirmPassword
            });
            window.location.href = "/login?registered=true";
        } catch (err) {
            showAlert("authAlert", err.message || "Could not create account.");
            setLoading(submitBtn, false, "Create Account", "Creating account...");
        }
    });
}
