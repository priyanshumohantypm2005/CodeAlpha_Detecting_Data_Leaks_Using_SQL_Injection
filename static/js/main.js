/**
 * Global Cyber SaaS Interface Logic
 */
document.addEventListener("DOMContentLoaded", () => {
    // Dynamic Navbar Glass Blur Effect
    const navbar = document.querySelector(".navbar");
    window.addEventListener("scroll", () => {
        if (window.scrollY > 20) {
            navbar.style.background = "rgba(7, 10, 17, 0.92)";
            navbar.style.boxShadow = "0 4px 20px rgba(0, 0, 0, 0.4)";
        } else {
            navbar.style.background = "rgba(7, 10, 17, 0.75)";
            navbar.style.boxShadow = "none";
        }
    });

    // Animate Counters
    const counters = document.querySelectorAll(".counter");
    counters.forEach(counter => {
        const target = parseInt(counter.getAttribute("data-target") || "0", 10);
        let count = 0;
        const speed = Math.max(1, Math.ceil(target / 40));
        
        const updateCounter = () => {
            count += speed;
            if (count >= target) {
                counter.innerText = target.toLocaleString();
            } else {
                counter.innerText = count.toLocaleString();
                requestAnimationFrame(updateCounter);
            }
        };
        updateCounter();
    });

    // Auto-dismiss Flash Alerts
    setTimeout(() => {
        const alerts = document.querySelectorAll(".alert-dismissible");
        alerts.forEach(alert => {
            alert.style.opacity = "0";
            alert.style.transition = "opacity 0.5s ease";
            setTimeout(() => alert.remove(), 500);
        });
    }, 5000);
});
