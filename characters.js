/* ============================================================
   NOOB'S HANGOUT — CHARACTER CHAT
   Characters: Noob, Dummy, Firebrand, Miraheze, Darkheart
   Uses the existing Node.js character API.
   ============================================================ */

(() => {
  "use strict";

  const API = "/api/hangout/characters";

  const CHARACTERS = {
    noob: {
      name: "Noob",
      image: "noob.png",
      description: "Outgoing, casual, and confident."
    },
    dummy: {
      name: "Dummy",
      image: "dummy.png",
      description: "Quiet, reserved, and socially awkward."
    },
    firebrand: {
      name: "Firebrand",
      image: "firebrand.png",
      description: "Serious, disciplined, and commanding."
    },
    miraheze: {
      name: "Miraheze",
      image: "miraheze.png",
      description: "Social, witty, enthusiastic, and talkative."
    },
    darkheart: {
      name: "Darkheart",
      image: "darkheart.png",
      description: "Mysterious, calculating, and dry-witted."
    }
  };

  let selectedCharacter = "noob";
  let characterData = {};
  let sending = false;

  const root = document.getElementById("characters-tab");

  if (!root) {
    console.error("[Characters] Could not find #characters-tab.");
    return;
  }

  const token = () =>
    localStorage.getItem("vault_token") ||
    window.myToken ||
    "";

  async function request(path, options = {}) {
    const response = await fetch(API + path, {
      method: options.method || "GET",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token()
      },
      body: options.body ? JSON.stringify(options.body) : undefined
    });

    let data;

    try {
      data = await response.json();
    } catch {
      throw new Error("The server returned an invalid response.");
    }

    if (!response.ok) {
      throw new Error(data.error || "Something went wrong.");
    }

    return data;
  }

  function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#039;"
    })[character]);
  }

  function getCharacter(id) {
    return CHARACTERS[id] || CHARACTERS.noob;
  }

  function currentData() {
    return characterData[selectedCharacter] || {
      history: [],
      gifts: [],
      messageCount: 0
    };
  }

  function renderLayout() {
    root.innerHTML = `
      <div class="character-system">

        <div class="character-heading">
          <h2>characters</h2>
          <p>talk to the residents of noob's hangout.</p>
        </div>

        <div class="character-layout">

          <aside class="character-sidebar">
            <h3>characters</h3>
            <div id="character-list"></div>
          </aside>

          <section class="character-chat-panel">

            <header class="character-profile">
              <img id="character-avatar" alt="">
              <div>
                <h3 id="character-name">Noob</h3>
                <p id="character-description"></p>
              </div>
            </header>

            <div id="character-messages" class="character-messages">
              <p class="character-loading">loading conversation...</p>
            </div>

            <form id="character-chat-form" class="character-input-area">
              <input
                id="character-input"
                type="text"
                maxlength="1000"
                placeholder="message..."
                autocomplete="off"
                required
              >
              <button id="character-send" type="submit">send</button>
            </form>

            <div class="character-chat-footer">
              <span id="character-message-count">0 messages</span>
              <span>your conversations are saved separately</span>
            </div>

          </section>

          <aside class="character-gift-panel">
            <h3>character gifts</h3>
            <p class="character-gift-description">
              chat with characters to unlock their gifts.
            </p>
            <div id="character-gifts"></div>
          </aside>

        </div>
      </div>
    `;

    renderCharacterList();

    document
      .getElementById("character-chat-form")
      .addEventListener("submit", sendMessage);
  }

  function renderCharacterList() {
    const list = document.getElementById("character-list");

    list.innerHTML = Object.entries(CHARACTERS).map(([id, character]) => `
      <button
        type="button"
        class="character-choice ${id === selectedCharacter ? "active" : ""}"
        data-character="${id}"
      >
        <img
          src="/hangout/characters/images/${character.image}"
          alt=""
          onerror="this.style.visibility='hidden'"
        >
        <span>${escapeHTML(character.name)}</span>
      </button>
    `).join("");

    list.querySelectorAll("[data-character]").forEach(button => {
      button.addEventListener("click", () => {
        selectCharacter(button.dataset.character);
      });
    });
  }

  async function selectCharacter(id) {
    if (!CHARACTERS[id]) return;

    selectedCharacter = id;

    renderCharacterList();
    renderProfile();

    const messages = document.getElementById("character-messages");
    messages.innerHTML = `
      <p class="character-loading">loading conversation...</p>
    `;

    try {
      const result = await request(
        "?character=" + encodeURIComponent(id)
      );

      if (result.selected) {
        characterData[id] = result.selected;
      }

      renderConversation();
      renderGifts();

    } catch (error) {
      messages.innerHTML = `
        <p class="character-error">${escapeHTML(error.message)}</p>
      `;
    }
  }

  function renderProfile() {
    const character = getCharacter(selectedCharacter);

    document.getElementById("character-avatar").src =
      "/hangout/characters/images/" + character.image;

    document.getElementById("character-name").textContent =
      character.name;

    document.getElementById("character-description").textContent =
      character.description;
  }

  function renderConversation() {
    const data = currentData();
    const messages = document.getElementById("character-messages");

    const history = Array.isArray(data.history)
      ? data.history
      : [];

    if (!history.length) {
      messages.innerHTML = `
        <div class="character-empty">
          <h3>start a conversation</h3>
          <p>send a message to ${escapeHTML(getCharacter(selectedCharacter).name)}.</p>
        </div>
      `;
    } else {
      messages.innerHTML = history.map(line => `
        <div class="character-message ${
          line.role === "user" ? "user-message" : "reply-message"
        }">
          <div class="character-message-author">
            ${line.role === "user"
              ? "you"
              : escapeHTML(getCharacter(selectedCharacter).name)}
          </div>
          <div class="character-message-text">
            ${escapeHTML(line.text)}
          </div>
        </div>
      `).join("");
    }

    messages.scrollTop = messages.scrollHeight;

    document.getElementById("character-message-count").textContent =
      (data.messageCount || 0) + " messages";
  }

  async function sendMessage(event) {
    event.preventDefault();

    if (sending) return;

    const input = document.getElementById("character-input");
    const button = document.getElementById("character-send");
    const message = input.value.trim();

    if (!message) return;

    sending = true;
    button.disabled = true;
    button.textContent = "...";
    input.disabled = true;

    try {
      const result = await request("/chat", {
        method: "POST",
        body: {
          character: selectedCharacter,
          message
        }
      });

      characterData[selectedCharacter] = {
        history: result.history || [],
        gifts: result.gifts || [],
        messageCount: result.messageCount || 0
      };

      input.value = "";

      renderConversation();
      renderGifts();

    } catch (error) {
      alert(error.message);
    } finally {
      sending = false;
      button.disabled = false;
      button.textContent = "send";
      input.disabled = false;
      input.focus();
    }
  }

  function renderGifts() {
    const container = document.getElementById("character-gifts");
    const data = currentData();
    const gifts = Array.isArray(data.gifts) ? data.gifts : [];

    if (!gifts.length) {
      container.innerHTML = `
        <p class="character-loading">no gifts available.</p>
      `;
      return;
    }

    container.innerHTML = gifts.map(gift => {
      let status;

      if (gift.claimed) {
        status = `<span class="gift-status claimed">claimed</span>`;
      } else if (gift.unlocked) {
        status = `
          <button
            type="button"
            class="character-claim-button"
            data-gift="${escapeHTML(gift.id)}"
          >
            claim
          </button>
        `;
      } else {
        status = `
          <span class="gift-status locked">
            ${Math.max(0, gift.milestone - (data.messageCount || 0))}
            messages left
          </span>
        `;
      }

      return `
        <div class="character-gift">
          <div class="character-gift-name">
            ${escapeHTML(gift.name)}
          </div>

          <div class="character-gift-reward">
            ${Number(gift.coins).toLocaleString()} coins
          </div>

          <div class="character-gift-particle">
            ${escapeHTML(gift.particleName)}
          </div>

          ${status}
        </div>
      `;
    }).join("");

    container.querySelectorAll("[data-gift]").forEach(button => {
      button.addEventListener("click", () => {
        claimGift(button.dataset.gift);
      });
    });
  }

  async function claimGift(giftId) {
    const button = document.querySelector(
      `[data-gift="${CSS.escape(giftId)}"]`
    );

    if (button) {
      button.disabled = true;
      button.textContent = "claiming...";
    }

    try {
      const result = await request("/gift", {
        method: "POST",
        body: {
          character: selectedCharacter,
          giftId
        }
      });

      if (result.claimed) {
        const gift = currentData().gifts.find(
          item => item.id === giftId
        );

        if (gift) gift.claimed = true;

        renderGifts();

        alert(
          "Gift recorded!\n\n" +
          "Reward: " + result.reward.coins + " coins\n" +
          "Particle: " + result.reward.particleName +
          "\n\n" +
          "Note: the coin and particle economy connection is not active yet."
        );
      }

    } catch (error) {
      alert(error.message);
      renderGifts();
    }
  }

  async function initialize() {
    renderLayout();
    renderProfile();

    if (!token()) {
      document.getElementById("character-messages").innerHTML = `
        <p class="character-error">
          please sign in before talking to characters.
        </p>
      `;
      return;
    }

    try {
      const result = await request("");

      (result.characters || []).forEach(character => {
        characterData[character.id] = character;
      });

      await selectCharacter(selectedCharacter);

    } catch (error) {
      document.getElementById("character-messages").innerHTML = `
        <p class="character-error">${escapeHTML(error.message)}</p>
      `;
    }
  }

  initialize();

})();
