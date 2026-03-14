/**
 * Particleground setup for Quantum Lab
 */

document.addEventListener(
  'DOMContentLoaded',
  function () {
    // Initialize particle background
    particleground(document.getElementById('particles'), {
      dotColor: '#2544e3',        // Quantum blue particles
      lineColor: '#2544e3',       // Quantum blue connecting lines
      particleRadius: 3,          // Smaller particles for subtle effect
      proximity: 80,              // Connection distance
      density: 6000,              // Particle density
      parallax: false             // Disable parallax to avoid conflicts
    });

    console.log('Particleground initialized for Quantum Lab background');
  },
  false
);
