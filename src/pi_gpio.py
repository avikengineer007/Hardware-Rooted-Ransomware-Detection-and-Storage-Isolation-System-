"""
Raspberry Pi 4 / CM4 Physical UI: Status LEDs & Restore/Unlock Button.

Uses `gpiozero` on Raspberry Pi hardware, with an automatic in-memory mock
fallback for VM/desktop testing.
"""

from __future__ import annotations

from typing import Callable, Optional

from src.isolation import SystemState


class PiHardwareUI:
    """Controls Green/Yellow/Red status LEDs and physical restore button."""

    def __init__(
        self,
        green_pin: int = 17,
        yellow_pin: int = 27,
        red_pin: int = 22,
        button_pin: int = 23,
        on_restore_press: Optional[Callable[[], None]] = None,
    ) -> None:
        self.on_restore_press = on_restore_press
        self.led_states = {"green": False, "yellow": False, "red": False}
        self._hw_available = False

        try:
            from gpiozero import Button, LED  # type: ignore

            self._green = LED(green_pin)
            self._yellow = LED(yellow_pin)
            self._red = LED(red_pin)
            self._button = Button(button_pin, bounce_time=0.1)
            if self.on_restore_press:
                self._button.when_pressed = self.on_restore_press
            self._hw_available = True
        except Exception:
            self._green = None
            self._yellow = None
            self._red = None
            self._button = None

    def set_state(self, state: SystemState) -> None:
        self.led_states = {
            "green": state == SystemState.NORMAL,
            "yellow": state == SystemState.SUSPICIOUS,
            "red": state == SystemState.ISOLATED,
        }
        if self._hw_available:
            self._green.on() if self.led_states["green"] else self._green.off()
            self._yellow.on() if self.led_states["yellow"] else self._yellow.off()
            self._red.on() if self.led_states["red"] else self._red.off()

    def simulate_button_press(self) -> None:
        """For testing without physical GPIO hardware."""
        if self.on_restore_press:
            self.on_restore_press()
