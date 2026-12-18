package com.example.shop;

import java.util.List;
import java.util.Map;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    @GetMapping
    public List<Order> myOrders(@AuthenticationPrincipal LoginUser user,
                                @RequestParam(defaultValue = "createdAt") String sort) {
        return orderService.findByOwner(user.getId(), sort);
    }

    @GetMapping("/{orderId}")
    public Order detail(@AuthenticationPrincipal LoginUser user, @PathVariable long orderId) {
        return orderService.findById(orderId);
    }

    @PutMapping("/{orderId}/address")
    public void changeAddress(@AuthenticationPrincipal LoginUser user, @PathVariable long orderId,
                              @RequestBody Map<String, String> body) {
        orderService.changeAddress(user.getId(), orderId, body.get("address"));
    }

    @GetMapping("/search")
    public List<Order> search(@AuthenticationPrincipal LoginUser user, @RequestParam String status,
                              @RequestParam(defaultValue = "DESC") String direction) {
        return orderService.search(user.getId(), status, direction);
    }

    @GetMapping("/export")
    public List<Order> exportAll() {
        return orderService.findAll();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{orderId}")
    public void delete(@PathVariable long orderId) {
        orderService.delete(orderId);
    }
}
