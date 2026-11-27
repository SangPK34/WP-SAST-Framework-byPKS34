/**
 * Frontend booking slot preview script for Demo Booking Portal.
 */
(function () {
    'use strict';

    document.addEventListener('DOMContentLoaded', function () {
        var cards = document.querySelectorAll('.demo-booking-slot');
        var previewBox = document.getElementById('demo-booking-tooltip');
        if (!previewBox) {
            return;
        }
        cards.forEach(function (card) {
            card.addEventListener('mouseenter', function () {
                var noteHtml = card.dataset.tooltipNote || '';
                previewBox.innerHTML = noteHtml;
            });
        });
    });
})();
