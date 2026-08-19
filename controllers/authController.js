const userModel = require('../models/user-model');
const bcrypt = require('bcrypt');
const { generateToken } = require("../utils/generateToken");

module.exports.registerUser = async (req, res) => {
    try {
        const { fullname, email, password } = req.body;

        const user = await userModel.findOne({ email });

        if (user) {
            req.flash("error", "You already have an account, please login.");
            return res.redirect("/");
        }

        bcrypt.genSalt(10, (err, salt) => {
            if (err) return res.send(err.message);

            bcrypt.hash(password, salt, async (err, hash) => {
                if (err) return res.send(err.message);

                const newUser = await userModel.create({
                    fullname,
                    email,
                    password: hash
                });

                const token = generateToken(newUser);

                res.cookie("token", token);
                return res.redirect("/shop");
            });
        });

    } catch (err) {
        console.log(err.message);
        res.status(500).send(err.message);
    }
};

module.exports.loginUser = async (req, res) => {
    let {email, password} = req.body
    let user = await userModel.findOne({email : email})
    if (!user) {
        req.flash("error", "Email or password is incorrect.");
        return res.redirect("/");
    }

    bcrypt.compare(password, user.password, (err, result)=>{
        if(result){
            let token = generateToken(user);
            res.cookie("token", token);
            return res.redirect("/shop");
        }
        else{
            req.flash("error", "Email or password is incorrect.");
            return res.redirect("/");
        }
    })
}

module.exports.logout = async (req, res) => {
    res.clearCookie("token")
    return res.redirect("/")
}    