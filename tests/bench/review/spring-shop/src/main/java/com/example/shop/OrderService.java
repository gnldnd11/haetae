package com.example.shop;

import java.util.List;
import java.util.Set;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OrderService {

    private static final Set<String> DIRECTIONS = Set.of("ASC", "DESC");

    private final OrderMapper orderMapper;

    public OrderService(OrderMapper orderMapper) {
        this.orderMapper = orderMapper;
    }

    public List<Order> findByOwner(long ownerId, String sort) {
        return orderMapper.findByOwner(ownerId, sort);
    }

    public Order findById(long orderId) {
        return orderMapper.findById(orderId);
    }

    @Transactional
    public void changeAddress(long userId, long orderId, String address) {
        Order order = orderMapper.findById(orderId);
        if (order == null || order.getOwnerId() != userId) {
            throw new NotFoundException();
        }
        orderMapper.updateAddress(orderId, address);
    }

    public List<Order> search(long ownerId, String status, String direction) {
        String dir = DIRECTIONS.contains(direction.toUpperCase()) ? direction.toUpperCase() : "DESC";
        return orderMapper.search(ownerId, status, dir);
    }

    public List<Order> findAll() {
        return orderMapper.findAll();
    }

    @Transactional
    public void delete(long orderId) {
        orderMapper.delete(orderId);
    }
}
