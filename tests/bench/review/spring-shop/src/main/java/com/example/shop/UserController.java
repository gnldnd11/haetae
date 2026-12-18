package com.example.shop;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserRepository users;

    public UserController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/me")
    public User me(@AuthenticationPrincipal LoginUser login) {
        return users.findById(login.getId()).orElseThrow(NotFoundException::new);
    }

    @PutMapping("/me")
    public User update(@AuthenticationPrincipal LoginUser login, @RequestBody User changes) {
        User user = users.findById(login.getId()).orElseThrow(NotFoundException::new);
        changes.setId(user.getId());
        return users.save(changes);
    }

    @PutMapping("/me/nickname")
    public User nickname(@AuthenticationPrincipal LoginUser login, @RequestBody NicknameRequest req) {
        User user = users.findById(login.getId()).orElseThrow(NotFoundException::new);
        user.setNickname(req.nickname());
        return users.save(user);
    }
}

record NicknameRequest(String nickname) {}

class User {
    private Long id;
    private String email;
    private String nickname;
    private String role;
    private int points;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getNickname() { return nickname; }
    public void setNickname(String nickname) { this.nickname = nickname; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    public int getPoints() { return points; }
    public void setPoints(int points) { this.points = points; }
}
